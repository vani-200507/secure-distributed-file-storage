import os
import sys
import grpc

# Arahkan ke folder proto
sys.path.append(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "proto"
    )
)

import file_storage_pb2
import file_storage_pb2_grpc


GATEWAY_ADDRESS = "localhost:50051"


def test_without_client_certificate():

    # =========================
    # LOAD CA CERTIFICATE
    # =========================
    cert_path = os.path.join(
        os.path.dirname(__file__),
        "..",
        "certs",
        "ca.crt"
    )

    with open(cert_path, "rb") as f:
        ca_cert = f.read()

    # =========================
    # HANYA MENGGUNAKAN CA
    # =========================
    # Sengaja TIDAK menggunakan:
    # client.crt
    # client.key
    #
    # Ini untuk menguji apakah server
    # benar-benar mewajibkan client certificate.

    credentials = grpc.ssl_channel_credentials(
        root_certificates=ca_cert
    )

    # =========================
    # BUAT SECURE CHANNEL
    # =========================

    channel = grpc.secure_channel(
        GATEWAY_ADDRESS,
        credentials
    )

    try:
        # =========================
        # COBA TUNGGU SAMPAI CONNECT
        # =========================

        grpc.channel_ready_future(channel).result(
            timeout=5
        )

        # Kalau sampai sini berarti server
        # menerima client tanpa sertifikat.
        print()
        print("===================================")
        print("TC-04 : FAIL")
        print("Client tanpa sertifikat diterima!")
        print("===================================")

    except grpc.FutureTimeoutError:

        # Timeout berarti TLS handshake gagal
        # karena client tidak mempunyai sertifikat.
        print()
        print("===================================")
        print("TC-04 : PASS")
        print("Client tanpa sertifikat ditolak.")
        print("mTLS berhasil mewajibkan client certificate.")
        print("===================================")

    except grpc.RpcError as e:

        # Error koneksi juga menunjukkan
        # client tidak berhasil melakukan handshake.
        print()
        print("===================================")
        print("TC-04 : PASS")
        print("Client tanpa sertifikat ditolak.")
        print("Status :", e.code())
        print("Detail :", e.details())
        print("===================================")

    finally:
        channel.close()


if __name__ == "__main__":
    test_without_client_certificate()