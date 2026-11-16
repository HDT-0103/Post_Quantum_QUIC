# When Certificates Outgrow the Budget

Testbed đo ảnh hưởng của kích thước chứng chỉ (hậu lượng tử) lên độ trễ handshake QUIC
dưới giới hạn chống khuếch đại 3× (RFC 9000 §8.1). Proposal: [docs/](docs/).

## Cấu trúc

```
cmd/certgen     tạo chuỗi ECDSA root -> intermediate -> leaf, leaf có extension đệm N byte
cmd/server      server quic-go tối giản (QLOGDIR=... để ghi qlog)
cmd/client      client quic-go: -group x25519 (K1) | mlkem (K2), in 1 dòng JSON / handshake
internal/certgen
scripts/
  provision_kali.sh   cài đặt 1 lần trên VM Linux
  netns.sh            2 namespace pq-client(10.10.0.1) <-> pq-server(10.10.0.2) qua veth
  netem.sh            đặt RTT / mất gói trên cả hai đầu veth
  verify_testbed.sh   kiểm tra toàn bộ testbed trước khi đo
  amp_check.py        kiểm tra từ pcap: server dừng ở 3× ngân sách
  mldsa_chains.sh     tạo chuỗi ML-DSA-44/65/87 thật bằng OpenSSL >= 3.5 và đo kích thước
  record_env.sh       ghi lại phiên bản kernel / Go / quic-go ...
runner/  analysis/  results/  report/
```

## Môi trường

| Vai trò | Máy | Ghi chú |
|---|---|---|
| Phát triển, tạo chứng chỉ ML-DSA | macOS (Go 1.27.3, OpenSSL 3.6) | `make build`, `make real-sizes` |
| Chạy thí nghiệm | Kali Linux trong VMware Fusion (4 vCPU, 8 GB, NAT) | cần Linux cho `ip netns` + `tc netem` |

Các biến được cố định: quic-go **v0.65.0** (vendored trong `vendor/`), Go **1.27.3** (`toolchain` trong go.mod),
GSO tắt (`QUIC_GO_DISABLE_GSO=true`) và offload veth tắt để netem xử lý từng gói,
session ticket / 0-RTT tắt để mọi lần đo đều là full handshake.

## Setup lần đầu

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

Mặc định `VM_HOST=chriss@192.168.125.131`. Đổi IP VM: `make verify VM_HOST=chriss@<ip>`
(IP hiện tại lấy bằng `vmrun getGuestIPAddress "<file .vmx>"`). Shell đăng nhập của VM là fish,
nên Makefile gọi mọi lệnh từ xa qua `bash -lc`.

Dependency Go được vendor (`go mod vendor` trên Mac) vì DNS của VMware NAT trả về gói tin lỗi
định dạng mà bộ phân giải của Go từ chối; nhờ vậy VM build được mà không cần mạng. Sau khi đổi
dependency, chạy lại `go mod vendor` rồi `make sync`. Kết quả được tạo trong VM; `make fetch` kéo
`results/` về Mac (`make sync` không ghi đè `results/` trong VM).

VM lab cho phép `chriss` dùng sudo không mật khẩu (`/etc/sudoers.d/90-pqquic`); xoá file này khi
xong project.

Snapshot `pre-pqquic-provision` của VM được chụp trước khi provisioning, dùng để quay lại nếu cần.

## `verify_testbed.sh` kiểm tra gì

1. Độ chính xác độ trễ netem với RTT 0/20/50/100/300 ms (ping, chấp nhận lệch từ −0,2 đến +2,5 ms).
2. Độ chính xác mất gói 1% và 5% mỗi chiều (round-trip ≈ 1-(1-p)²).
3. Không mất gói ngoài ý muốn ở 200 Mbit/s (iperf3 UDP).
4. Handshake QUIC K1/K2 chạy được; RTT 50 ms: chuỗi nhỏ ≈ 1 RTT, chuỗi 10 KB ≈ 2 RTT.
5. Từ pcap phía server: số byte server gửi trước datagram thứ hai của client ≤ 3× số byte nhận.

## Số liệu nền đã có

Kích thước chuỗi thật (leaf + intermediate, `results/real_chains/real_chain_sizes.csv`, OpenSSL 3.6.4):

| Thuật toán | Certificate msg | CertificateVerify | Tổng byte xác thực |
|---|---:|---:|---:|
| ECDSA P-256 | 955 | 78 | 1.033 |
| ML-DSA-44 | 8.144 | 2.428 | 10.572 |
| ML-DSA-65 | 11.202 | 3.317 | 14.519 |
| ML-DSA-87 | 15.118 | 4.635 | 19.753 |

Hằng số quic-go v0.65.0 liên quan (đã đọc trong mã nguồn):
`InitialPacketSize = 1280` (client đệm mọi datagram Initial lên 1280 B → ngân sách K1 ≈ 3.840 B,
K2 ≈ 7.680 B), `amplificationFactor = 3`, cửa sổ nghẽn ban đầu 32 × 1280 ≈ 40 KB
(không gây nhiễu trong dải 1–20 KB).

## Kết quả kiểm chứng testbed (16/11/2026, `results/verify/`)

Kali Rolling, kernel 6.18.9, Go 1.27.3, quic-go v0.65.0 — `verify_testbed.sh`: **tất cả đều đạt**.

| Kiểm tra | Kết quả |
|---|---|
| RTT netem 0 / 20 / 50 / 100 / 300 ms | ping đo được 0,05 / 21,2 / 51,2 / 101,2 / 301,1 ms (netem cộng thêm khoảng 1,2 ms cố định → dùng RTT đo được trong phân tích, `rtt_calibration.csv`) |
| Mất gói 1% / 5% mỗi chiều | round-trip 1,7% / 10,7% (lý thuyết 2,0% / 9,75%) |
| iperf3 UDP 200 Mbit/s | 0% mất gói |
| Handshake RTT 50 ms, chuỗi nhỏ (K1 / K2) | 54,4 / 55,2 ms ≈ 1 RTT |
| Handshake RTT 50 ms, 10 KB (K1 / K2) | 105,9 / 106,6 ms ≈ 2 RTT |
| pcap K1, 10 KB | client gửi 1 datagram (1.280 B) → server gửi đúng 3 datagram = 3.840 B rồi dừng |
| pcap K2, 10 KB | client gửi 2 datagram (2.560 B) → server gửi đúng 6 datagram = 7.680 B rồi dừng |

Tổng byte server gửi trong handshake 10 KB: K1 10.704 B và K2 11.856 B. Phần chênh +1.152 B
chủ yếu là ciphertext ML-KEM trong ServerHello: khi ngân sách tăng gấp đôi thì phần server phải
gửi cũng tăng theo.
