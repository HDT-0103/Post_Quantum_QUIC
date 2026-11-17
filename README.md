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

## Tuần 2 — S1: ngưỡng 3× (RQ1)

Chạy lại:

```bash
make sync
ssh chriss@192.168.125.131 'bash -lc "cd pqquic && sudo python3 runner/sweep.py S1 --out results/raw/S1 && .venv/bin/python analysis/parse_qlog.py results/raw/S1"'
rsync -az --exclude qlog chriss@192.168.125.131:pqquic/results/raw/S1/ results/raw/S1/
python3 analysis/plot_s1.py results/raw/S1
```

S1 gồm 2.360 handshake ở RTT 50 ms (ping đo được 52 ms), không mất gói, chạy hết 5 phút:
S1-coarse (1–20 KB, bước 1 KB, ×20), S1-fine (bước 128 B quanh hai ngưỡng, ×10),
S1-edge (bước 16 B, ×20), S1-noamp (server tắt giới hạn 3×, ×5).
Số liệu: `results/raw/S1/handshakes.csv`, tóm tắt: `results/S1_summary.csv`,
đồ thị: `results/figures/fig_s1_*.png|pdf`.

| | Ngân sách 3× | Ngưỡng theo mô hình | Ngưỡng đo được (1 RTT → 2 RTT) | Thời gian 1 RTT / 2 RTT |
|---|---:|---:|---:|---:|
| K1 X25519 | 3.840 B | 3.442 B | 3.426 → 3.456 B | 55,5 / 107,3 ms |
| K2 X25519MLKEM768 | 7.680 B | 6.060 B | 6.045 → 6.076 B | 55,3 / 107,7 ms |

- Mô hình trong [analysis/model.py](analysis/model.py) dự đoán đúng 100% trong 1.790 handshake
  có kích thước cách ngưỡng hơn 32 B. Sát ngưỡng thì kết quả 1 hay 2 RTT là ngẫu nhiên, vì quic-go
  thêm một transport parameter GREASE dài 0–15 B.
- Hybrid ML-KEM chỉ nâng ngưỡng thêm **+2.618 B**, không phải +3,6 KB như mô hình ngây thơ
  (ngân sách 3,6 → 7,2 KB): ServerHello lớn thêm 1.088 B và không gộp được vào datagram đầu.
- Cả chuỗi ML-DSA-44 (10.572 B) lẫn ML-DSA-65 (14.519 B) đều vượt ngưỡng với **cả K1 và K2** →
  luôn tốn thêm 1 RTT (≈ +52 ms ở RTT 50 ms). Chuỗi ECDSA (1.033 B) nằm xa dưới ngưỡng.
- Server đối chứng (tắt 3×) luôn xong trong 1 RTT ⇒ RTT phát sinh hoàn toàn do giới hạn 3×.
- **Giới hạn cứng của quic-go:** client từ chối dữ liệu Handshake vượt 16 KiB
  (`MaxCryptoStreamOffset`, lỗi `CRYPTO_BUFFER_EXCEEDED`) ⇒ chuỗi có A > 16.224 B, trong đó có
  **ML-DSA-87 thật (19.753 B)**, không bắt tay được dù có hay không có giới hạn 3×.
- Khoảng 1,7% số handshake chậm thêm 20–150 ms dù không mất gói hay truyền lại; hiện tượng này
  có ở cả server đối chứng nên là nhiễu lập lịch của VM. Đồ thị S1 vì vậy dùng trung vị/IQR;
  khi đọc p95 ở S2/S3 cần tính đến nhiễu này.

## Tuần 3 — S2 (RTT) và S3 (mất gói): chi phí độ trễ (RQ2)

Chạy lại:

```bash
make sync
ssh chriss@192.168.125.131 'bash -lc "cd pqquic && sudo python3 runner/sweep.py S2 --out results/raw/S2 && sudo python3 runner/sweep.py S3 --out results/raw/S3 && .venv/bin/python analysis/parse_qlog.py results/raw/S2 results/raw/S3"'
for s in S2 S3; do rsync -az --exclude qlog chriss@192.168.125.131:pqquic/results/raw/$s/ results/raw/$s/; done
python3 analysis/plot_s23.py --s2 results/raw/S2 --s3 results/raw/S3
```

Ba chuỗi thật (ECDSA 1.033 B, ML-DSA-44 10.572 B, ML-DSA-65 14.519 B) × K1/K2, mỗi điều kiện chạy
với **cả server thường và server đối chứng tắt 3×**, nên chi phí của giới hạn 3× được đo trực tiếp
bằng hiệu (server − đối chứng), kèm khoảng tin cậy 95% bootstrap.
S2: RTT 20/100/300 ms, không mất gói, ×20 (720 handshake). S3: RTT 100 ms, mất gói 0/1/3/5% mỗi chiều,
×100 (4.800 handshake). **Không handshake nào thất bại.** Số liệu: `results/S2_summary.csv`,
`results/S3_summary.csv`, đồ thị `results/figures/fig_s2_rtt.*`, `fig_s3_{loss,cost,cdf}.*`.

**S2 — chi phí theo RTT** (trung vị, ping đo được 20,5 / 100,6 / 301,0 ms):

| Chuỗi | K | 20 ms | 100 ms | 300 ms |
|---|---|---:|---:|---:|
| ECDSA | K1, K2 | ≈ 0 | ≈ 0 | ≈ 0 |
| ML-DSA-44 | K1 | +20 ms | +102 ms | +301 ms (8/20 lần chỉ +0,67 RTT) |
| ML-DSA-44 | K2 | +21 ms | +103 ms | **+199 ms = 0,67 RTT (20/20)** |
| ML-DSA-65 | K1 / K2 | +21 / +19 ms | +99 ms | +302 ms |

- Ở 20 và 100 ms, chuỗi vượt ngưỡng tốn đúng thêm 1 RTT, đúng như S1.
- **Ở 300 ms, chi phí có thể nhỏ hơn 1 RTT.** quic-go chưa có mẫu RTT nên đặt PTO ban đầu
  2 × 100 ms = 200 ms (`DefaultInitialRTT`), sớm hơn lúc phản hồi của server về tới (≈ 300 ms).
  Client vì vậy gửi lại Initial: 2 datagram 1.280 B, làm server có thêm 7.680 B ngân sách giữa
  chừng, và handshake K2 + ML-DSA-44 xong ở 1,67 RTT (đã kiểm từ qlog).
  - Với K1 + ML-DSA-44, server tiêu 2.560 B của phần ngân sách mới vào việc gửi lại chính Initial
    (PTO của server hết hạn trong lúc bị chặn). Phần còn lại thiếu khoảng 2,3 KB, nên chỉ 8/20 lần
    may mắn về thứ tự sự kiện mới xong ở 1,67 RTT.
  - ML-DSA-65 thì thiếu quá nhiều nên vẫn tốn 2 RTT.
  - Hiệu ứng này phụ thuộc cài đặt: RFC 9002 khuyến nghị RTT ban đầu 333 ms (PTO ≈ 1 s), khi đó
    không xảy ra ở 300 ms.

**S3 — chi phí dưới mất gói** (RTT 100 ms; chi phí = server − đối chứng):

| Mất gói | ML-DSA-44 trung vị | ML-DSA-44 trung bình | ML-DSA-65 trung vị | ML-DSA-65 trung bình | ECDSA |
|---|---:|---:|---:|---:|---:|
| 0% | +101 ms | +101 ms | +101 ms | +101 ms | ≈ 0 |
| 1% | +102 ms | +90 … +96 ms | +101 ms | +93 … +112 ms | ≈ 0 |
| 3% | +101 ms | +67 … +84 ms | +102 ms | +139 … +144 ms | ≈ 0 |
| 5% | K1 +100 / K2 ≈ 0 ms | +77 … +81 ms | K1 +108 / K2 +13 ms | +87 … +136 ms | ≈ 0 |

(khoảng "…" là K2 … K1 hoặc K1 … K2; CI 95% của trung bình rộng khoảng ±30 ms, xem CSV).

- Trung vị vẫn là +1 RTT tới 3% mất gói. Ở 5%, server đối chứng với K2 cũng cần ≥ 2 RTT trong
  khoảng 50–60% số lần (do phải khôi phục mất gói), nên RTT thêm do 3× trùng vào RTT khôi phục và
  chi phí trung vị gần về 0.
- Với ML-DSA-44, chi phí trung bình **giảm** khi mất gói tăng, vì chồng lấn với việc khôi phục mất
  gói. Với ML-DSA-65 thì chi phí lại **tăng**, tới khoảng 140 ms ở 3%.
- **Cơ chế làm phần đuôi tệ hơn:** server bị giới hạn 3× không được gửi gì, kể cả truyền lại, cho
  tới khi nhận thêm một datagram của client. Nếu datagram đó (ACK đệm 1.280 B của client) hoặc một
  phần chuyến đầu của server bị mất, server phải chờ PTO của client.
  - Điều này xảy ra ở 1,3% / 7,7% / 8,7% số handshake bị giới hạn khi mất gói 1 / 3 / 5%.
  - Mỗi lần như vậy server chờ 200–1.000 ms (trung vị 233 ms), và handshake mất khoảng 510 ms
    (≈ 5 RTT) thay vì 206 ms.
  - Riêng hiện tượng này góp khoảng +27–33 ms vào thời gian trung bình ở 3–5%.
  - Server đối chứng không có điểm yếu này, vì nó đã gửi hết chuyến bay ngay từ đầu.
- K2 nhạy với mất gói hơn K1 ngay cả khi không có 3×: ClientHello cần 2 datagram và ServerHello lớn
  hơn, nên có nhiều gói hơn phải tới nơi.
- p95 được ghi trong CSV nhưng không vẽ: với 100 lần chạy, nó chỉ dựa vào khoảng 5 handshake và nhảy
  theo từng bước PTO, nên CI rộng ±300 ms.
