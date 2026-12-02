Secure Distributed File Storage System



Project UTS Distributed Computing Security Model (DCSM).



Deskripsi



Secure Distributed File Storage System merupakan sistem penyimpanan file terdistribusi yang menggunakan arsitektur Client, API Gateway, Storage Primary, dan Storage Backup.



Sistem dirancang untuk menyediakan penyimpanan file yang aman dengan mekanisme:



\- Mutual TLS (mTLS)

\- Role-Based Access Control (RBAC)

\- Bell-LaPadula security labels

\- SHA-256 integrity verification

\- Audit logging

\- Replication ke Storage Backup

\- Failover ketika Storage Primary tidak tersedia



Arsitektur



Client

&#x20;  |

&#x20;  | mTLS

&#x20;  v

API Gateway :50051

&#x20;  |

&#x20;  +--------------------+

&#x20;  |                    |

&#x20;  v                    v

Primary :50052       Backup :50053





Struktur Repository

secure-file-storage/

├── gateway/

├── storage-primary/

├── storage-backup/

├── tests/

├── proto/

├── certs/

├── client.py

├── compose.yaml

├── docker-compose.yml

├── Dockerfile.gateway

├── Dockerfile.primary

├── Dockerfile.backup

├── requirements.txt

├── README.md

└── .gitignore



Security



mTLS

Client dan server menggunakan sertifikat untuk mengamankan komunikasi.



Access Control

Akses file dikontrol berdasarkan user dan security clearance.



Security label yang digunakan:



\- Public

\- Confidential

\- Secret



Integrity

File diverifikasi menggunakan SHA-256 untuk mendeteksi perubahan atau kerusakan file.



Replication

File yang berhasil di-upload ke Primary juga direplikasi ke Backup.



Failover

Backup dapat melayani permintaan ketika Storage Primary tidak tersedia.



Cara Menjalankan



Pastikan Docker Desktop sedang berjalan.



Build dan jalankan seluruh service:

docker compose -f docker-compose.yml up -d --build





Cek container:

docker compose -f docker-compose.yml ps





Service yang digunakan:



text

Gateway  : 50051

Primary  : 50052

Backup   : 50053





Pengujian



Test case yang digunakan:



| Test Case | Pengujian | Hasil |

|---|---|---|

| TC-01 | Upload dan Replication | PASS |

| TC-02 | Public mencoba membaca Secret | PASS - DENY |

| TC-03 | File Tampering / Integrity | PASS - SHA-256 mismatch |

| TC-04 | Client tanpa sertifikat | PASS - ditolak mTLS |

| TC-05 | Primary Offline / Failover | PASS - Backup melayani |

| TC-06 | Docker Compose | PASS - 3 container aktif 



Catatan Sertifikat



Private key tidak disertakan dalam repository.



File seperti `ca.key`, `client.key`, dan `server.key` dikecualikan melalui `.gitignore`.



`ca.key` merupakan private key CA dan tidak boleh dibagikan.
## Kubernetes Deployment

Sistem juga mendukung deployment menggunakan Kubernetes melalui Minikube.

### Kubernetes Components

Manifest Kubernetes tersedia di folder `k8s/`:

- namespace.yaml: konfigurasi namespace.
- storage.yaml: PersistentVolumeClaim untuk penyimpanan.
- apps.yaml: Deployment, Service, dan ServiceAccount.
- rbac.yaml: Role dan RoleBinding.
- network-policy.yaml: pembatasan komunikasi antar-pod.
- ingress.yaml: konfigurasi akses Gateway melalui Ingress.

### Security Controls

Implementasi Kubernetes menerapkan:

- ServiceAccount terpisah untuk setiap komponen.
- RBAC dengan prinsip least privilege.
- NetworkPolicy untuk membatasi komunikasi jaringan.
- Container berjalan menggunakan non-root user.
- Privilege escalation dinonaktifkan.
- Resource requests dan limits.
- TLS credentials disimpan menggunakan Kubernetes Secrets.

### Deployment Commands

Jalankan dari direktori proyek:

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/storage.yaml
kubectl apply -f k8s/apps.yaml
kubectl apply -f k8s/rbac.yaml
kubectl apply -f k8s/network-policy.yaml
kubectl apply -f k8s/ingress.yaml
