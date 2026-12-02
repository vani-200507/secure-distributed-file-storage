import os
import sys
import hashlib
import grpc

sys.path.append(os.path.join(os.path.dirname(__file__), "proto"))

import file_storage_pb2
import file_storage_pb2_grpc


GATEWAY_ADDRESS = "localhost:50051"

def connect_to_gateway():
    # =========================
    # LOAD SERTIFIKAT CA
    # =========================

    with open("certs/ca.crt", "rb") as f:
        ca_cert = f.read()

    # =========================
    # LOAD CLIENT CERTIFICATE
    # =========================

    with open("certs/client.crt", "rb") as f:
        client_cert = f.read()

    # =========================
    # LOAD CLIENT PRIVATE KEY
    # =========================

    with open("certs/client.key", "rb") as f:
        client_key = f.read()

    # =========================
    # KONFIGURASI mTLS
    # =========================

    credentials = grpc.ssl_channel_credentials(
        root_certificates=ca_cert,
        private_key=client_key,
        certificate_chain=client_cert
    )

    # =========================
    # SECURE CONNECTION
    # =========================

    channel = grpc.secure_channel(
        GATEWAY_ADDRESS,
        credentials
    )

    return file_storage_pb2_grpc.FileStorageStub(channel)


def upload_file(stub):
    path = input("Masukkan lokasi file: ")

    if not os.path.exists(path):
        print("File tidak ditemukan.")
        return

    filename = os.path.basename(path)

    with open(path, "rb") as f:
        content = f.read()

    username = input("Username: ")

    security_label = input(
        "Security Label (Public/Confidential/Secret): "
    )

    request = file_storage_pb2.UploadRequest(
        filename=filename,
        content=content,
        username=username,
        security_label=security_label
    )

    try:
        response = stub.Upload(request)

        print()
        print("Success :", response.success)
        print("Message :", response.message)

        if response.sha256:
            print("SHA-256 :", response.sha256)

    except grpc.RpcError as e:
        print()
        print("gRPC Error:", e.code())
        print("Detail:", e.details())


def download_file(stub):
    filename = input("Masukkan nama file: ")
    username = input("Username: ")

    request = file_storage_pb2.DownloadRequest(
        filename=filename,
        username=username
    )

    try:
        response = stub.Download(request)

        print()
        print("Success :", response.success)
        print("Message :", response.message)

        if response.success:
            output_path = "downloaded_" + filename

            with open(output_path, "wb") as f:
                f.write(response.content)

            print("File disimpan sebagai:", output_path)

            sha256 = hashlib.sha256(response.content).hexdigest()

            print("SHA-256 hasil download:", sha256)
            print("SHA-256 dari server    :", response.sha256)

            if sha256 == response.sha256:
                print("Integrity check: OK")
            else:
                print("Integrity check: FAILED")

    except grpc.RpcError as e:
        print()
        print("gRPC Error:", e.code())
        print("Detail:", e.details())


def list_files(stub):
    username = input("Username: ")

    try:
        response = stub.List(
            file_storage_pb2.ListRequest(
                username=username
            )
        )

        print()
        print("=== DAFTAR FILE ===")

        if not response.filenames:
            print("Tidak ada file.")

        for filename in response.filenames:
            print("-", filename)

    except grpc.RpcError as e:
        print()
        print("gRPC Error:", e.code())
        print("Detail:", e.details())

def delete_file(stub):
    filename = input("Masukkan nama file yang akan dihapus: ")
    username = input("Username: ")

    request = file_storage_pb2.DeleteRequest(
        filename=filename,
        username=username
    )

    try:
        response = stub.Delete(request)

        print()
        print("Success :", response.success)
        print("Message :", response.message)

    except grpc.RpcError as e:
        print()
        print("gRPC Error:", e.code())
        print("Detail:", e.details())


def main():
    print("===================================")
    print(" SECURE DISTRIBUTED FILE STORAGE")
    print("===================================")

    stub = connect_to_gateway()

    while True:
        print()
        print("1. Upload File")
        print("2. Download File")
        print("3. List File")
        print("4. Delete File")
        print("5. Keluar")

        pilihan = input("Pilih menu: ")

        if pilihan == "1":
            upload_file(stub)

        elif pilihan == "2":
            download_file(stub)

        elif pilihan == "3":
            list_files(stub)

        elif pilihan == "4":
            delete_file(stub)

        elif pilihan == "5":
            print("Program selesai.")
            break

        else:
            print("Pilihan tidak valid.")


if __name__ == "__main__":
    main()
