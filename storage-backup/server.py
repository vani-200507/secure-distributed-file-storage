import os
import sys
import hashlib
from concurrent import futures

import grpc

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "proto"))

import file_storage_pb2
import file_storage_pb2_grpc


STORAGE_DIR = os.path.join(os.path.dirname(__file__), "files")

os.makedirs(STORAGE_DIR, exist_ok=True)


class FileStorageService(file_storage_pb2_grpc.FileStorageServicer):

    def Upload(self, request, context):
        file_path = os.path.join(STORAGE_DIR, request.filename)

        with open(file_path, "wb") as f:
            f.write(request.content)

        sha256 = hashlib.sha256(request.content).hexdigest()

        print(f"[BACKUP UPLOAD] {request.filename}")
        print(f"[SHA256] {sha256}")

        return file_storage_pb2.UploadResponse(
            success=True,
            message="File berhasil disimpan di Backup",
            sha256=sha256
        )

    def Download(self, request, context):
        file_path = os.path.join(STORAGE_DIR, request.filename)

        if not os.path.exists(file_path):
            return file_storage_pb2.DownloadResponse(
                success=False,
                message="File tidak ditemukan di Backup"
            )

        with open(file_path, "rb") as f:
            content = f.read()

        sha256 = hashlib.sha256(content).hexdigest()

        return file_storage_pb2.DownloadResponse(
            success=True,
            message="File berhasil di-download dari Backup",
            content=content,
            sha256=sha256
        )

    def List(self, request, context):
        files = os.listdir(STORAGE_DIR)

        return file_storage_pb2.ListResponse(
            filenames=files
        )

    def Delete(self, request, context):
        file_path = os.path.join(STORAGE_DIR, request.filename)

        if not os.path.exists(file_path):
            return file_storage_pb2.DeleteResponse(
                success=False,
                message="File tidak ditemukan"
            )

        os.remove(file_path)

        return file_storage_pb2.DeleteResponse(
            success=True,
            message="File berhasil dihapus dari Backup"
        )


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
    # KONFIGURASI mTLS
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
        "[::]:50053",
        server_credentials
    )

    server.start()

    print("===================================")
    print(" STORAGE BACKUP")
    print(" Berjalan di port 50053")
    print(" mTLS aktif")
    print("===================================")

    server.wait_for_termination()


if __name__ == "__main__":
    serve()