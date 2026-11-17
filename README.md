# When Certificates Outgrow the Budget

Ảnh hưởng của kích thước chứng chỉ hậu lượng tử đến độ trễ handshake QUIC dưới giới hạn chống
khuếch đại 3× (RFC 9000 §8.1). Đề tài bonus môn Mạng máy tính nâng cao (CSC11004).

| Sản phẩm | Ở đâu |
|---|---|
| Báo cáo (PDF, 9 trang) | [report/report.pdf](report/report.pdf), nguồn [report/report.tex](report/report.tex) |
| Slide (PDF, 17 trang) | [report/slides.pdf](report/slides.pdf), nguồn [report/slides.tex](report/slides.tex) |
| Bảng kết quả cuối (kèm CI 95%) | [results/final/tables.md](results/final/tables.md), CSV trong `results/final/` |
| Đồ thị | `results/figures/*.{png,pdf}` |
| Đề xuất ban đầu | [docs/](docs/) |
| Nhật ký từng tuần | [docs/nhat-ky.md](docs/nhat-ky.md) |

## Kết quả chính

Đo trên 27.700 handshake (quic-go v0.65.0, hai network namespace + `tc netem`), với chuỗi ECDSA có
đệm và chuỗi ML-DSA thật. $A$ = byte Certificate + CertificateVerify.

| | K1 X25519 | K2 X25519MLKEM768 |
|---|---:|---:|
| Ngân sách 3× (client đệm datagram lên 1.280 B) | 3.840 B | 7.680 B |
| **Ngưỡng 1 RTT, mô hình** | **3.442 B** | **6.060 B** |
| Ngưỡng đo được (1 RTT cuối → 2 RTT đầu) | 3.426 → 3.456 B | 6.045 → 6.076 B |
| Mô hình của đề xuất (để so sánh) | 3.350 B | 5.862 B |

- **RQ1:** ClientHello lai làm ngân sách tăng gấp đôi nhưng ngưỡng chỉ tăng 76%, vì ServerHello lai
  lớn thêm 1.088 B và không gộp được vào datagram đầu.
  - Chuỗi ECDSA (1.033 B) nằm xa dưới ngưỡng.
  - ML-DSA-44 (10.572 B) và ML-DSA-65 (14.519 B) vượt ngưỡng với cả K1 lẫn K2.
  - ML-DSA-87 (19.753 B) không bắt tay được, vì quic-go từ chối dữ liệu CRYPTO vượt 16 KiB.
- **RQ2, RTT cao:** khi vượt ngưỡng, handshake tốn đúng thêm 1 RTT nếu RTT ≤ 200 ms. Ở 300 ms chỉ tốn
  thêm 200 ms, vì PTO đầu tiên của client (200 ms) gửi lại Initial và vô tình nạp thêm ngân sách.
- **RQ2, mất gói:** ở RTT 100 ms với mất gói 1–5%, chi phí trung vị vẫn là 1 RTT (15/16 ô) và trung
  bình 81–140 ms.
  - Server bị chặn không truyền lại được, nên khi mất datagram ServerHello hoặc ACK của client, nó
    "điếc" tới khi PTO của client hết hạn.
  - Điều này xảy ra ở 1,9 / 5,4 / 8,8% số handshake (mô hình: 1 − (1 − p)²) và làm p95 tăng thêm
    1–2 RTT.
- **Mô hình** ([analysis/model.py](analysis/model.py)) khớp 209/209 ô thí nghiệm không mất gói, kể cả
  thí nghiệm kiểm chứng ngoài mẫu ở RTT 300 ms.

## Chạy lại

Cần một Mac (hoặc Linux) để phát triển và một VM Linux để đo (`ip netns`, `tc netem`). Các lệnh dưới
chạy trên Mac; mọi thao tác trong VM đi qua ssh.

| Lệnh | Việc | Thời gian |
|---|---|---|
| `make verify` | kiểm tra testbed: độ trễ/mất gói netem, iperf3, handshake 1/2 RTT, pcap thấy tường 3× | 2 phút |
| `make campaigns` | chạy S1, S2, S2-sweep, S3, S3b trong VM, parse qlog, kéo kết quả về | khoảng 3 giờ |
| `make analyze` | đồ thị, bảng tóm tắt, bảng cuối kèm CI, kiểm tra mô hình | 3 phút |
| `make report` | `report/report.pdf` và `report/slides.pdf` (cần xelatex) | 1 phút |
| `make demo` | demo trực tiếp trong VM (`RTT=300` để thấy hiệu ứng nạp ngân sách) | 1 phút |
| **`make reproduce`** | tất cả các bước trên, từ kiểm tra testbed tới PDF | khoảng 3 giờ |

Chạy một phần: `make campaigns CAMPAIGNS="S2 S3"`. Đổi VM: `make verify VM_HOST=user@<ip>`.

### Setup lần đầu

**1. Trong VM Kali** (một lần, cần mật khẩu sudo): bật SSH và cho phép khoá của Mac.

```bash
sudo systemctl enable --now ssh
mkdir -p ~/.ssh && chmod 700 ~/.ssh
echo '<nội dung ~/.ssh/id_ed25519.pub của Mac>' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

**2. Trên Mac:**

```bash
make sync        # rsync repo sang ~/pqquic trong VM
make provision   # apt (iperf3, tcpdump, tshark, ...), Go 1.27.3 có kiểm sha256, venv Python, sysctl
make verify      # chạy toàn bộ kiểm tra, log về results/verify/
```

- `VM_HOST` mặc định là `chriss@192.168.125.131`. IP hiện tại của VM lấy bằng
  `vmrun getGuestIPAddress "<file .vmx>"`.
- Shell đăng nhập của VM là fish, nên Makefile gọi mọi lệnh từ xa qua `bash -lc`.
- Dependency Go được vendor (`vendor/`), vì DNS của VMware NAT trả về gói tin lỗi định dạng mà bộ
  phân giải của Go từ chối; nhờ vậy VM build được mà không cần mạng. Sau khi đổi dependency, chạy lại
  `go mod vendor` rồi `make sync`.
- Kết quả được tạo trong VM. `make fetch` kéo `results/` về Mac (trừ qlog, vốn ở lại VM). `make sync`
  không ghi đè `results/` trong VM.

## Cấu trúc

```
cmd/certgen       chuỗi ECDSA root -> intermediate -> leaf; leaf có extension đệm, -target-auth N
cmd/server        server quic-go tối giản (QLOGDIR=... để ghi qlog); bin/server-noamp = bản tắt 3×
cmd/client        client quic-go: -group x25519 (K1) | mlkem (K2), in 1 dòng JSON mỗi handshake
internal/certgen  tạo chứng chỉ và tính kích thước thông điệp TLS
runner/sweep.py   chạy một kịch bản (S1, S2, S2-sweep, S3) trong testbed, xáo trộn thứ tự
analysis/
  parse_qlog.py   qlog -> handshakes.csv (ngân sách, byte trước khi bị chặn, thời gian chặn, PTO, mất gói)
  model.py        mô hình: ngưỡng, phân rã byte, nạp ngân sách bởi PTO, xác suất server "điếc"
  plot_s1.py      đồ thị và tóm tắt S1
  plot_s23.py     đồ thị và tóm tắt S2, S3
  final.py        bảng cuối kèm CI 95%, kiểm tra mô hình, đồ thị cuối
scripts/
  provision_kali.sh  cài đặt VM một lần       netns.sh / netem.sh   testbed
  verify_testbed.sh  kiểm tra testbed         build.sh              build cả server-noamp
  run_campaigns.sh   mọi kịch bản             demo.sh               demo trực tiếp
  mldsa_chains.sh    chuỗi ML-DSA thật        amp_check.py, record_env.sh
report/           báo cáo và slide (LaTeX + PDF)
results/          tóm tắt, bảng cuối, đồ thị, log; results/raw/ (dữ liệu thô) không đưa vào git
docs/             đề xuất, nhật ký
```

## Môi trường đã dùng

Các biến được cố định:
- quic-go **v0.65.0** (vendored), Go **1.27.3** (`toolchain` trong go.mod);
- Kali Rolling, kernel 6.18.9, trong VMware Fusion (4 vCPU, 8 GB);
- GSO tắt (`QUIC_GO_DISABLE_GSO=true`) và offload veth tắt, để netem xử lý từng gói;
- session ticket và 0-RTT tắt, để mọi lần đo đều là full handshake.

Chuỗi ML-DSA thật được tạo bằng OpenSSL 3.6 trên Mac (`make real-sizes`).

**Dọn dẹp khi kết thúc:** VM lab cho phép `chriss` dùng sudo không mật khẩu
(`/etc/sudoers.d/90-pqquic`); xoá file này khi xong project. Snapshot `pre-pqquic-provision` của VM
được chụp trước khi provisioning, dùng để quay lại nếu cần.
