
import os
import sys
import json
import time
from datetime import datetime, timezone
from concurrent import futures

import grpc

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "proto"))

import file_storage_pb2
import file_storage_pb2_grpc


PRIMARY_ADDRESS = "primary:50052"
BACKUP_ADDRESS = "backup:50053"

BASE_DIR = os.path.dirname(__file__)
AUDIT_FILE = os.path.join(BASE_DIR, "audit_log.jsonl")
LABEL_FILE = os.path.join(BASE_DIR, "file_labels.json")

# Pemetaan peran awal untuk pengujian.
# Username di sini belum diverifikasi dengan password atau sertifikat.
USER_ROLES = {
    "vani": "Secret",
    "public_user": "Public",
    "confidential_user": "Confidential",
    "secret_user": "Secret",
}

LABEL_LEVELS = {
    "Public": 1,
    "Confidential": 2,
    "Secret": 3,
}


def write_audit(username, action, filename, decision, reason):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node": "gateway",
        "username": username or "unknown",
        "action": action,
        "filename": filename,
        "decision": decision,
        "reason": reason,
    }

    try:
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
        print(
            f"[GATEWAY AUDIT] {decision} | {action} | "
            f"{filename} | {reason}"
        )
    except OSError as e:
        print(f"[GATEWAY AUDIT ERROR] {e}")


def load_labels():
    if not os.path.exists(LABEL_FILE):
        return {}

    try:
        with open(LABEL_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError) as e:
        print(f"[LABEL ERROR] Gagal membaca metadata label: {e}")
        return {}


def save_label(filename, label):
    labels = load_labels()
    labels[filename] = label

    with open(LABEL_FILE, "w", encoding="utf-8") as f:
        json.dump(labels, f, indent=4)


def valid_filename(filename):
    return (
        bool(filename)
        and filename == os.path.basename(filename)
        and filename not in (".", "..")
    )


def can_read(username, filename):
    role = USER_ROLES.get(username)
    labels = load_labels()
    file_label = labels.get(filename)

    if role not in LABEL_LEVELS:
        return False, "Pengguna tidak memiliki peran yang terdaftar"

    if file_label not in LABEL_LEVELS:
        return False, "Label keamanan file tidak ditemukan"

    # Bell-LaPadula sederhana: clearance pengguna harus >= label file.
    if LABEL_LEVELS[role] < LABEL_LEVELS[file_label]:
        return False, (
            f"Akses ditolak: clearance {role} tidak cukup "
            f"untuk membaca file berlabel {file_label}"
        )

    return True, "Akses baca diizinkan oleh kebijakan label"


class GatewayService(file_storage_pb2_grpc.FileStorageServicer):

    def __init__(self):
        # Load CA certificate
        with open("certs/ca.crt", "rb") as f:
            ca_cert = f.read()

        # Load client certificate
        with open("certs/client.crt", "rb") as f:
            client_cert = f.read()

        # Load client private key
        with open("certs/client.key", "rb") as f:
            client_key = f.read()

        # mTLS credentials untuk koneksi Gateway -> Primary/Backup
        credentials = grpc.ssl_channel_credentials(
            root_certificates=ca_cert,
            private_key=client_key,
            certificate_chain=client_cert
        )

        self.primary_channel = grpc.secure_channel(
            PRIMARY_ADDRESS,
            credentials
        )

        self.backup_channel = grpc.secure_channel(
            BACKUP_ADDRESS,
            credentials
        )

        self.primary = file_storage_pb2_grpc.FileStorageStub(
            self.primary_channel
        )

        self.backup = file_storage_pb2_grpc.FileStorageStub(
            self.backup_channel
        )

    def Upload(self, request, context):
        filename = request.filename
        username = request.username
        label = request.security_label

        print(f"[GATEWAY] Upload: {filename}")

        if not valid_filename(filename):
            write_audit(
                username, "UPLOAD", filename, "DENY",
                "Nama file tidak valid"
            )
            return file_storage_pb2.UploadResponse(
                success=False,
                message="Nama file tidak valid"
            )

        if username not in USER_ROLES:
            write_audit(
                username, "UPLOAD", filename, "DENY",
                "Pengguna tidak memiliki peran yang terdaftar"
            )
            return file_storage_pb2.UploadResponse(
                success=False,
                message="Akses ditolak: peran pengguna tidak terdaftar"
            )

        if label not in LABEL_LEVELS:
            write_audit(
                username, "UPLOAD", filename, "DENY",
                "Label keamanan tidak valid"
            )
            return file_storage_pb2.UploadResponse(
                success=False,
                message="Label keamanan harus Public, Confidential, atau Secret"
            )

        # Untuk upload, pengguna hanya boleh menetapkan label
        # setinggi clearance perannya.
        role = USER_ROLES[username]
        if LABEL_LEVELS[label] > LABEL_LEVELS[role]:
            write_audit(
                username, "UPLOAD", filename, "DENY",
                f"Clearance {role} tidak boleh menetapkan label {label}"
            )
            return file_storage_pb2.UploadResponse(
                success=False,
                message="Akses ditolak: label melebihi clearance pengguna"
            )

        try:
            response = self.primary.Upload(request)

            if response.success:
                save_label(filename, label)
                write_audit(
                    username, "UPLOAD", filename, "ALLOW",
                    f"Upload berhasil; label {label}"
                )
                print("[GATEWAY] File berhasil dikirim ke Primary")
            else:
                write_audit(
                    username, "UPLOAD", filename, "DENY",
                    response.message
                )

            return response

        except grpc.RpcError as e:
            write_audit(
                username, "UPLOAD", filename, "DENY",
                f"Primary tidak tersedia: {e.code().name}"
            )
            return file_storage_pb2.UploadResponse(
                success=False,
                message="Primary tidak tersedia"
            )

    def Download(self, request, context):
        filename = request.filename
        username = request.username

        print(f"[GATEWAY] Download: {filename}")

        if not valid_filename(filename):
            write_audit(
                username, "DOWNLOAD", filename, "DENY",
                "Nama file tidak valid"
            )
            return file_storage_pb2.DownloadResponse(
                success=False,
                message="Nama file tidak valid"
            )

        allowed, reason = can_read(username, filename)

        if not allowed:
            write_audit(
                username, "DOWNLOAD", filename, "DENY", reason
            )
            return file_storage_pb2.DownloadResponse(
                success=False,
                message=reason
            )

        try:
            response = self.primary.Download(request)

            if response.success:
                write_audit(
                    username, "DOWNLOAD", filename, "ALLOW",
                    "Download berhasil dari Primary"
                )
                return response

            # Jangan memakai Backup untuk menutupi file Primary
            # yang terdeteksi berubah atau rusak.
            if "SHA-256 mismatch" in response.message:
                write_audit(
                    username, "DOWNLOAD", filename, "DENY",
                    "SHA-256 mismatch di Primary"
                )
                print("[GATEWAY] SHA-256 mismatch terdeteksi")
                print("[GATEWAY] Download ditolak")
                return response

            # Jika Primary merespons tetapi file tidak ada,
            # izinkan percobaan Backup setelah pemeriksaan akses.
            write_audit(
                username, "DOWNLOAD", filename, "DENY",
                response.message
            )

        except grpc.RpcError:
            print("[GATEWAY] Primary tidak tersedia")

        print("[GATEWAY] Mencoba Backup...")

        try:
            response = self.backup.Download(request)

            if response.success:
                write_audit(
                    username, "DOWNLOAD", filename, "ALLOW",
                    "Download berhasil dari Backup"
                )
            else:
                write_audit(
                    username, "DOWNLOAD", filename, "DENY",
                    response.message
                )

            return response

        except grpc.RpcError:
            write_audit(
                username, "DOWNLOAD", filename, "DENY",
                "Primary dan Backup tidak tersedia"
            )
            return file_storage_pb2.DownloadResponse(
                success=False,
                message="Primary dan Backup tidak tersedia"
            )

    def List(self, request, context):
        username = request.username

        if username not in USER_ROLES:
            write_audit(
                username, "LIST", "*", "DENY",
                "Pengguna tidak memiliki peran yang terdaftar"
            )
            return file_storage_pb2.ListResponse()

        try:
            response = self.primary.List(request)
            labels = load_labels()

            # Tampilkan hanya file yang boleh dibaca pengguna.
            visible_files = []
            for filename in response.filenames:
                allowed, _ = can_read(username, filename)
                if allowed:
                    visible_files.append(filename)

            write_audit(
                username, "LIST", "*", "ALLOW",
                "Daftar file difilter berdasarkan label keamanan"
            )

            return file_storage_pb2.ListResponse(
                filenames=visible_files
            )

        except grpc.RpcError:
            print("[GATEWAY] Primary tidak tersedia, menggunakan Backup")

            try:
                response = self.backup.List(request)
                labels = load_labels()

                visible_files = []
                for filename in response.filenames:
                    allowed, _ = can_read(username, filename)
                    if allowed:
                        visible_files.append(filename)

                write_audit(
                    username, "LIST", "*", "ALLOW",
                    "Daftar file dari Backup difilter berdasarkan label"
                )

                return file_storage_pb2.ListResponse(
                    filenames=visible_files
                )

            except grpc.RpcError:
                write_audit(
                    username, "LIST", "*", "DENY",
                    "Primary dan Backup tidak tersedia"
                )
                return file_storage_pb2.ListResponse()

    def Delete(self, request, context):
        filename = request.filename
        username = request.username

        if not valid_filename(filename):
            write_audit(
                username, "DELETE", filename, "DENY",
                "Nama file tidak valid"
            )
            return file_storage_pb2.DeleteResponse(
                success=False,
                message="Nama file tidak valid"
            )

        # Tahap awal: hanya peran Secret yang boleh menghapus.
        if USER_ROLES.get(username) != "Secret":
            write_audit(
                username, "DELETE", filename, "DENY",
                "Hanya peran Secret yang diizinkan menghapus file"
            )
            return file_storage_pb2.DeleteResponse(
                success=False,
                message="Akses ditolak: hanya peran Secret yang boleh menghapus"
            )

        try:
            response = self.primary.Delete(request)

            write_audit(
                username,
                "DELETE",
                filename,
                "ALLOW" if response.success else "DENY",
                response.message
            )

            if response.success:
                labels = load_labels()
                labels.pop(filename, None)
                with open(LABEL_FILE, "w", encoding="utf-8") as f:
                    json.dump(labels, f, indent=4)

            return response

        except grpc.RpcError:
            write_audit(
                username, "DELETE", filename, "DENY",
                "Primary tidak tersedia"
            )
            return file_storage_pb2.DeleteResponse(
                success=False,
                message="Primary tidak tersedia"
            )


def serve():
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=10)
    )

    # ==============================
    # LOAD SERTIFIKAT mTLS
    # ==============================

    with open("certs/server.key", "rb") as f:
        server_key = f.read()

    with open("certs/server.crt", "rb") as f:
        server_cert = f.read()

    with open("certs/ca.crt", "rb") as f:
        ca_cert = f.read()

    # ==============================
    # KONFIGURASI mTLS
    # ==============================

    server_credentials = grpc.ssl_server_credentials(
        [(server_key, server_cert)],
        root_certificates=ca_cert,
        require_client_auth=True
    )

    # ==============================
    # REGISTER SERVICE
    # ==============================

    file_storage_pb2_grpc.add_FileStorageServicer_to_server(
        GatewayService(),
        server
    )

    # ==============================
    # SECURE PORT
    # ==============================

    server.add_secure_port(
        "[::]:50051",
        server_credentials
    )

    server.start()

    print("===================================")
    print(" API GATEWAY")
    print(" Berjalan di port 50051")
    print(" Primary : 50052")
    print(" Backup  : 50053")
    print(" RBAC + Label checks aktif")
    print(" mTLS aktif")
    print("===================================")

    try:
        while True:
            time.sleep(86400)
    except KeyboardInterrupt:
        server.stop(0)


if __name__ == "__main__":
    serve()