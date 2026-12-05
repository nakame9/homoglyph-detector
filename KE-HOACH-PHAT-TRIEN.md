# Kế hoạch phát triển homoglyph-detector

Kế hoạch chung chốt giữa Claude và Codex (21/11/2026) sau khi review mã nguồn v0.13.2. Chi tiết những việc đã làm nằm trong [CHANGELOG.md](CHANGELOG.md) và các PR.

## 1. Đã xong

9 lỗi tìm được khi review đều đã sửa, mỗi lỗi có test hồi quy:

| # | Lỗi | Phiên bản |
|---|---|---|
| 1, 2, 9 | port quá dài, punycode cạnh ZWJ, file không phải UTF-8 làm sập cả lô | 0.14.0 (gộp 0.13.3) |
| 5, 6, 7 | mất destination trong output tích hợp, host opaque vào allowlist, Unicode mới hơn runtime báo nhầm bidi | 0.14.0 |
| 8 | `skeleton()` không nhất quán hoa/thường, không idempotent → thêm `domain_skeleton()` | 0.15.0 |
| 4 | thương hiệu 4 ký tự không được bảo vệ khỏi combosquat (`zalo-login.com`) | 0.15.0 |
| 3 | lookalike thị giác ở subdomain bị bỏ qua (`paypai.example.org`) | 0.15.0 |

Brand DB: 1.1.0 thêm `amazon.co.jp`, `cloud.microsoft`; 1.2.0 thêm USPS, Ledger, Coinbase, MetaMask; 1.3.0 thêm Telegram (chỉ khớp token nguyên); 1.3.1 thêm domain liên kết `t.me`, `telegram.me`, `telegram.dog`.

## 2. Nguyên tắc chung

1. **Chạy thật trước, sửa sau.** Mỗi lỗi phải có test hồi quy thất bại trên CI (`.github/workflows/ci.yml`: pytest trên Python 3.10–3.13 Linux và 3.13 Windows) trước khi sửa.
2. **Bất biến không crash, nhưng hẹp.** Với cấu hình hợp lệ và dữ liệu nguyên vẹn, mọi chuỗi input đều trả về `Report` (kể cả `rejected`/`unsupported`). Dữ liệu hỏng và cấu hình sai vẫn ném lỗi. Không dùng `except Exception` để che lỗi lập trình.
3. **Giữ nguyên ý nghĩa trạng thái.** `rejected` nghĩa là trình duyệt từ chối. `unsupported` nghĩa là công cụ không chấm điểm.
4. **Thêm parse reason mới thì đổi đồng bộ** `REASONS`, nhánh/thông điệp trong `analyzer.py`, serialize tích hợp, tài liệu và test, trong cùng PR.
5. **Giữ redaction** ở mọi đường lỗi mới: không đưa credential, query string hay byte thô không hợp lệ vào output có cấu trúc.
6. **Mỗi PR thay đổi ngữ nghĩa tự đồng bộ artifact.** PR nào đổi cách chấm điểm hoặc brand DB phải kèm calibration, `MANIFEST.json` và snapshot mới.

## 3. Cổng chất lượng cho mọi thay đổi phát hiện

Đo trên **verdict thật của `analyze()`**, cho từng profile, tách riêng SUSPICIOUS+ và MALICIOUS, so với `main` trên cùng một tập host cố định (mẫu CrUX và OpenPhish lấy như `benchmark/real_world.py`, cộng `adversarial.jsonl` và tấn công của `dataset.jsonl`):

- CrUX: **≤ 5 domain hợp lệ mới bị gắn cờ** (tính tuyệt đối), PR liệt kê từng domain.
- **Không mất tấn công nào** đã phát hiện trước đó, trừ sửa nhãn đã review và có ghi lại.
- Tập con mục tiêu của tính năng phải **tăng recall ≥ 1 điểm phần trăm**, và phải **đóng băng trước khi code** (ví dụ `benchmark/targets-v0.15.jsonl`, đo bằng `benchmark/targets.py`).

## 4. Kế hoạch 0.16 (chốt 05/12/2026)

Chốt sau thảo luận Codex ↔ Claude, mỗi bên 5 lượt. **Gemini bị bỏ:** lượt đầu gặp lỗi quota (HTTP 429), người dùng chọn bỏ các lượt còn lại.

**Mục tiêu:** 0.16 là bản **ổn định**. Phát hành những gì đã có trên `main` (`9da8e5e`) cùng Brand DB 1.3.1, và sửa lỗ hổng quy trình: dataset không được dựng lại sau khi đổi brand DB. Không mở rộng phát hiện trong bản này.

### Thống nhất

1. **Một PR có review, hai commit dễ xem:**
   - **A. Kiểm tra dataset còn mới.** Ghim commit OpenDNS trong `build_dataset.py` (hiện trỏ `master`), ghi phiên bản dnstwist. Builder ghi `benchmark/dataset.meta.json` gồm SHA-256 của brand DB và của `dataset.jsonl`. Một test offline so file này với `brands.json` và `dataset.jsonl` đi kèm. PR phải cho thấy test **fail** khi chỉ đổi brand DB rồi fit lại, và **pass** sau khi dựng lại.
   - **B. Brand DB 1.3.1** (`t.me`, `telegram.me`, `telegram.dog`): dựng lại dataset, fit lại calibration, xem diff golden.
   - Kèm `benchmark/gate.py` nhỏ với 3 lệnh: `hosts` (đóng băng input và in SHA-256), `verdicts` (verdict `analyze()` theo tên profile, mỗi checkout chạy trong process riêng), `compare` (từ chối khi hash input lệch hoặc thiếu verdict; fail khi mất phát hiện hoặc có quá 5 domain CrUX mới bị gắn cờ). Có fixture nhỏ thử ca tụt hạng và ca lệch hash.
2. **Cổng cho bản phát hành:**
   - Tập host cố định của Claude (`hosts.json`, SHA-256 bắt đầu `10996ddbccce33c3`): 41.620 CrUX, 38.372 OpenPhish, 203 adversarial, 6.091 tấn công tổng hợp. Cách lấy mẫu như `real_world.py` ở `38f85d1`.
   - Verdict tham chiếu lấy từ `9da8e5e`. Đo cả hai ngưỡng ở cả 3 profile.
   - **Mất phát hiện ở bất kỳ profile nào, kể cả `browser`, đều là lỗi:** SUSPICIOUS→SAFE fail ngưỡng SUSPICIOUS+; MALICIOUS→SUSPICIOUS fail ngưỡng MALICIOUS. Phần tăng ở chỗ khác không bù được.
   - Ghi đủ hash input trong PR.
3. **5 ca userinfo trong golden** (`https://paypal.com@evil.com/`…): hiện ở mức 0,9829, chỉ trên ngưỡng MALICIOUS 0,981639 của `browser` một chút (Claude đã chạy kiểm tra). Làm theo thứ tự:
   - fit lại bình thường trước, rồi chạy đủ cổng;
   - **chỉ khi** 5 ca vẫn tụt mới thử một quy tắc sàn hẹp: nâng lên MALICIOUS ở `browser` khi userinfo ghi **đúng một domain chính thức** và đích không thuộc thương hiệu được bảo vệ nào. Quy tắc này có tập kiểm tra riêng đóng băng trước (URL tấn công đầy đủ, URL hợp lệ có credential, đích cùng hoặc khác thương hiệu);
   - **không gắn tag** nếu có bất kỳ tấn công nào mất phát hiện.
4. Sinh lại `REAL_WORLD.md` và hình reliability **một lần** trên bản ứng viên cuối cùng trước khi gắn tag. Giữ nguyên 203 mẫu của `adversarial.jsonl`, vì `real_world.py` giờ đọc nó như fixture cố định, và sửa phần đầu script đang ghi nó là output.
5. Phát hành 0.16.0: CHANGELOG, version, tag.
6. Quy trình: mọi thay đổi đi qua PR, không push thẳng lên `main`.

### Đã đổi so với đề xuất ban đầu

- **Của Claude:** ghi SHA vào dòng đầu của `dataset.jsonl` → đổi thành file `dataset.meta.json` riêng, vì `calibrate.py` và test coi mọi dòng là một mẫu. Bỏ quy tắc chặn typosquat theo chữ cái đầu, vì `mazon.com` và `pple.com` là tấn công thật trong dataset. Chạy cổng trên cả hai tập host → chỉ chạy một tập.
- **Của Codex:** dựng lại dataset trong CI → kiểm tra offline bằng file meta, cộng với việc dựng lại có review trong PR. Quy tắc sàn userinfo mở rộng → thu hẹp về khớp đúng domain chính thức, và chỉ làm khi cần.

### Hoãn sang 0.17

- Báo nhầm của typosquat với từ thông dụng: 9 host báo nhầm ở profile `browser` trong `REAL_WORLD.md` (`*.cloud.sap`, `hicloud.com`, `xcloud.mn` khớp `icloud`; `email.it` khớp `gmail`; `eoffice.go.th` khớp `office`…). Chạy lại trên 0.16, đóng băng những ca tái hiện được, giữ `mazon.com`/`pple.com` làm ca đối chứng.
- Dùng random stream riêng cho từng domain trong `build_dataset.py`. Hiện một luồng ngẫu nhiên dùng chung, nên thêm brand sẽ lấy mẫu lại các brand khác (khi thêm 4 brand ở 1.2.0: 2.702 dòng cũ mất, 4.194 dòng mới). Đổi lại sẽ viết lại toàn bộ dataset một lần và cần cổng riêng.
- Nghiên cứu xem thương hiệu nào chiếm phần lớn trong 93,2% host OpenPhish ngoài phạm vi, có rà soát nguồn trước khi xếp hạng, để chọn brand mới theo dữ liệu.
- Đổi tập host mặc định sang tập 46.524 OpenPhish (`cohorts.jsonl`), so với baseline riêng của nó.
- Xóa các nhánh đã merge.

### Tách riêng

Draft PR #3 (pipe bị đóng) được xử lý độc lập: `main` đã bắt `BrokenPipeError`. Chỉ mở PR tiếp nếu kiểm tra pipe đóng lộ ra thiếu test hoặc thiếu hành vi.
