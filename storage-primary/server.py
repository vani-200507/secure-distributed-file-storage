import os
import sys
import hashlib
import json
from datetime import datetime, timezone
from concurrent import futures

import grpc

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "proto"))

import file_storage_pb2
import file_storage_pb2_grpc


STORAGE_DIR = os.path.join(os.path.dirname(__file__), "files")
HASH_FILE = os.path.join(STORAGE_DIR, "hashes.json")
AUDIT_FILE = os.path.join(STORAGE_DIR, "audit_log.jsonl")

BACKUP_ADDRESS = "backup:50053"

os.makedirs(STORAGE_DIR, exist_ok=True)


# =========================
# JSON AUDIT LOG
# =========================

def write_audit(username, action, filename, decision, reason):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node": "storage-primary",
        "username": username or "unknown",
        "action": action,
        "filename": filename,
        "decision": decision,
        "reason": reason
    }

    try:
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

        print(
            f"[AUDIT] {decision} | {action} | "
            f"{filename} | {reason}"
        )

    except OSError as e:
        print(f"[AUDIT ERROR] Gagal menulis audit log: {e}")


# =========================
# HASH MANAGEMENT
# =========================

def load_hashes():
    if not os.path.exists(HASH_FILE):
        return {}

    try:
        with open(HASH_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    except (json.JSONDecodeError, OSError) as e:
        print(f"[HASH ERROR] Gagal membaca hashes.json: {e}")
        return {}


def save_hashes(hashes):
    with open(HASH_FILE, "w", encoding="utf-8") as f:
        json.dump(hashes, f, indent=4)


# =========================
# FILE STORAGE SERVICE
# =========================

class FileStorageService(file_storage_pb2_grpc.FileStorageServicer):

    def __init__(self):
        # =========================
        # LOAD SERTIFIKAT mTLS
        # =========================

        with open("certs/ca.crt", "rb") as f:
            ca_cert = f.read()

        with open("certs/client.crt", "rb") as f:
            client_cert = f.read()

        with open("certs/client.key", "rb") as f:
            client_key = f.read()

        # =========================
        # mTLS PRIMARY -> BACKUP
        # =========================

        credentials = grpc.ssl_channel_credentials(
            root_certificates=ca_cert,
            private_key=client_key,
            certificate_chain=client_cert
        )

        self.backup_channel = grpc.secure_channel(
            BACKUP_ADDRESS,
            credentials
        )

        self.backup = file_storage_pb2_grpc.FileStorageStub(
            self.backup_channel
        )

    # =========================
    # UPLOAD
    # =========================

    def Upload(self, request, context):
        filename = os.path.basename(request.filename)

        if not filename or filename != request.filename:
            write_audit(
                request.username,
                "UPLOAD",
                request.filename,
                "DENY",
                "Nama file tidak valid"
            )

            return file_storage_pb2.UploadResponse(
                success=False,
                message="Nama file tidak valid"
            )

        file_path = os.path.join(STORAGE_DIR, filename)

        try:
            # Simpan file ke Primary
            with open(file_path, "wb") as f:
                f.write(request.content)

            sha256 = hashlib.sha256(request.content).hexdigest()

            # Simpan hash asli
            hashes = load_hashes()
            hashes[filename] = sha256
            save_hashes(hashes)

        except OSError as e:
            write_audit(
                request.username,
                "UPLOAD",
                filename,
                "DENY",
                f"Gagal menyimpan file: {e}"
            )

            return file_storage_pb2.UploadResponse(
                success=False,
                message="Gagal menyimpan file di Primary"
            )

        print(f"[UPLOAD] {filename}")
        print(f"[USER] {request.username}")
        print(f"[LABEL] {request.security_label}")
        print(f"[SHA256] {sha256}")

        # Catat file berhasil disimpan di Primary
        write_audit(
            request.username,
            "UPLOAD",
            filename,
            "ALLOW",
            "File berhasil disimpan di Primary"
        )

        # =========================
        # REPLIKASI KE BACKUP
        # =========================

        try:
            backup_response = self.backup.Upload(request)

            if backup_response.success:
                print("[REPLICATION] File berhasil dikirim ke Backup")
            else:
                print("[REPLICATION] Backup gagal menerima file")

        except grpc.RpcError as e:
            print("[REPLICATION] Backup tidak tersedia")
            print(e)

        return file_storage_pb2.UploadResponse(
            success=True,
            message="File berhasil disimpan di Primary dan dikirim ke Backup",
            sha256=sha256
        )

    # =========================
    # DOWNLOAD
    # =========================

    def Download(self, request, context):
        filename = os.path.basename(request.filename)

        if not filename or filename != request.filename:
            write_audit(
                request.username,
                "DOWNLOAD",
                request.filename,
                "DENY",
                "Nama file tidak valid"
            )

            return file_storage_pb2.DownloadResponse(
                success=False,
                message="Nama file tidak valid"
            )

        file_path = os.path.join(STORAGE_DIR, filename)

        if not os.path.exists(file_path):
            write_audit(
                request.username,
                "DOWNLOAD",
                filename,
                "DENY",
                "File tidak ditemukan di Primary"
            )

            return file_storage_pb2.DownloadResponse(
                success=False,
                message="File tidak ditemukan di Primary"
            )

        try:
            with open(file_path, "rb") as f:
                content = f.read()

        except OSError as e:
            write_audit(
                request.username,
                "DOWNLOAD",
                filename,
                "DENY",
                f"Gagal membaca file: {e}"
            )

            return file_storage_pb2.DownloadResponse(
                success=False,
                message="Gagal membaca file di Primary"
            )

        current_sha256 = hashlib.sha256(content).hexdigest()

        # Ambil hash asli
        hashes = load_hashes()
        original_sha256 = hashes.get(filename)

        print(f"[DOWNLOAD] {filename}")
        print(f"[USER] {request.username}")
        print(f"[ORIGINAL SHA256] {original_sha256}")
        print(f"[CURRENT SHA256] {current_sha256}")

        # =========================
        # INTEGRITY CHECK
        # =========================

        if original_sha256 and current_sha256 != original_sha256:
            print("[INTEGRITY] SHA-256 MISMATCH - File telah berubah!")

            write_audit(
                request.username,
                "DOWNLOAD",
                filename,
                "DENY",
                "SHA-256 mismatch: file berubah atau rusak"
            )

            return file_storage_pb2.DownloadResponse(
                success=False,
                message="SHA-256 mismatch! File telah berubah atau rusak."
            )

        print("[INTEGRITY] SHA-256 cocok")

        write_audit(
            request.username,
            "DOWNLOAD",
            filename,
            "ALLOW",
            "Integritas SHA-256 cocok"
        )

        return file_storage_pb2.DownloadResponse(
            success=True,
            message="File berhasil di-download dari Primary",
            content=content,
            sha256=current_sha256
        )

    # =========================
    # LIST
    # =========================

    def List(self, request, context):
        try:
            files = [
                filename
                for filename in os.listdir(STORAGE_DIR)
                if filename not in ("hashes.json", "audit_log.jsonl")
                and os.path.isfile(
                    os.path.join(STORAGE_DIR, filename)
                )
            ]

            write_audit(
                request.username,
                "LIST",
                "*",
                "ALLOW",
                "Daftar file berhasil diambil"
            )

            print(f"[LIST] User: {request.username}")

            return file_storage_pb2.ListResponse(
                filenames=files
            )

        except OSError as e:
            write_audit(
                request.username,
                "LIST",
                "*",
                "DENY",
                f"Gagal membaca daftar file: {e}"
            )

            return file_storage_pb2.ListResponse()

    # =========================
    # DELETE
    # =========================

    def Delete(self, request, context):
        filename = os.path.basename(request.filename)

        if not filename or filename != request.filename:
            write_audit(
                request.username,
                "DELETE",
                request.filename,
                "DENY",
                "Nama file tidak valid"
            )

            return file_storage_pb2.DeleteResponse(
                success=False,
                message="Nama file tidak valid"
            )

        file_path = os.path.join(STORAGE_DIR, filename)

        if not os.path.exists(file_path):
            write_audit(
                request.username,
                "DELETE",
                filename,
                "DENY",
                "File tidak ditemukan"
            )

            return file_storage_pb2.DeleteResponse(
                success=False,
                message="File tidak ditemukan"
            )

        try:
            os.remove(file_path)

            # Hapus hash file
            hashes = load_hashes()

            if filename in hashes:
                del hashes[filename]

            save_hashes(hashes)

        except OSError as e:
            write_audit(
                request.username,
                "DELETE",
                filename,
                "DENY",
                f"Gagal menghapus file: {e}"
            )

            return file_storage_pb2.DeleteResponse(
                success=False,
                message="Gagal menghapus file dari Primary"
            )

        print(f"[DELETE] {filename}")
        print(f"[USER] {request.username}")

        # Catat penghapusan di Primary
        write_audit(
            request.username,
            "DELETE",
            filename,
            "ALLOW",
            "File berhasil dihapus dari Primary"
        )

        # =========================
        # HAPUS JUGA DARI BACKUP
        # =========================

        try:
            backup_response = self.backup.Delete(request)

            if backup_response.success:
                print("[REPLICATION] File juga dihapus dari Backup")
            else:
                print("[REPLICATION] File tidak berhasil dihapus dari Backup")

        except grpc.RpcError as e:
            print("[REPLICATION] Backup tidak tersedia")
            print(e)

        return file_storage_pb2.DeleteResponse(
            success=True,
            message="File berhasil dihapus dari Primary dan Backup"
        )


# =========================
# START SERVER
# =========================

def serve():
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=10)
    )

    # =========================
    # LOAD SERTIFIKAT SERVER
    # =========================

    with open("certs/server.key", "rb") as f:
        server_key = f.read()

    with open("certs/server.crt", "rb") as f:
        server_cert = f.read()

    with open("certs/ca.crt", "rb") as f:
        ca_cert = f.read()

    # =========================
    # KONFIGURASI mTLS SERVER
    # =========================

    server_credentials = grpc.ssl_server_credentials(
        [(server_key, server_cert)],
        root_certificates=ca_cert,
        require_client_auth=True
    )

    # =========================
    # REGISTER SERVICE
    # =========================

    file_storage_pb2_grpc.add_FileStorageServicer_to_server(
        FileStorageService(),
        server
    )

    # =========================
    # SECURE PORT
    # =========================

    server.add_secure_port(
        "[::]:50052",
        server_credentials
    )

    server.start()

    print("===================================")
    print(" STORAGE PRIMARY")
    print(" Berjalan di port 50052")
    print(" Backup      : 50053")
    print(" Audit Log   : audit_log.jsonl")
    print(" mTLS aktif")
    print("===================================")

    server.wait_for_termination()


if __name__ == "__main__":
    serve()