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

Brand DB: 1.1.0 thêm `amazon.co.jp`, `cloud.microsoft`; 1.2.0 thêm USPS, Ledger, Coinbase, MetaMask; 1.3.0 thêm Telegram (chỉ khớp token nguyên); 1.3.1 thêm domain liên kết `t.me`, `telegram.me`, `telegram.dog`. 1.4.0 thêm 30 thương hiệu theo `benchmark/brand-candidates.md` (xem CHANGELOG).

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
- **Không mất tấn công nào** đã phát hiện trước đó, trừ sửa nhãn đã review và có ghi lại. Đã ghi: 0.17, 24 hoán vị từ thường trong `NOT_LOOKALIKES` (`benchmark/build_dataset.py`). 0.17.1, Brand DB 1.4.0 (chủ dự án chấp nhận 05/12/2026): 6 tấn công tổng hợp Punycode chỉ có bằng chứng thị giác yếu (`xn--anazn-yua.com`, `xn--gglc-0qaa.com`, `xn--metansk-rgc.io`, `xn--mon-una.vn`, `xn--netamsk-t4a.com`, `xn--vieconbank-jyd.com.vn`) từ SUSPICIOUS về SAFE ở `default`: trên `main` chúng đạt đúng 0,5001, nên fit lại nào cũng có thể đổi; 3 host `xn--clu-*.microsoft` ở `browser` từ MALICIOUS về SUSPICIOUS (vẫn cảnh báo).
- **Tập host cố định từ 0.17** (thay tập `10996ddb…` của 0.16): `python benchmark/gate.py hosts benchmark/.cache/gate-hosts-v0.17.json` dựng lại đúng file có SHA-256 `36a927782285f7bd…`: 41.620 CrUX, 47.232 OpenPhish (30.000 mẫu đều cộng mọi host trong phạm vi của Brand DB 1.3.1), 203 adversarial, 7.561 tấn công tổng hợp (96.608 host khác nhau). Verdict tham chiếu lấy từ `main` ở `21769e4`, lưu ở `benchmark/.cache/gate-verdicts-main-21769e4.json`. Mục hoãn "đổi sang 46.524 host OpenPhish (`cohorts.jsonl`)" được thay bằng tập này.
- Tập con mục tiêu của tính năng phải **tăng recall ≥ 1 điểm phần trăm**, và phải **đóng băng trước khi code** (ví dụ `benchmark/targets-v0.15.jsonl`, đo bằng `benchmark/targets.py`).
- **ROC-AUC và F1 tổng hợp** (`test_calibrated_quality_does_not_regress`): từ Brand DB 1.4.0 ngưỡng AUC ≥ 0,9 áp cho `roc_auc_typo_matched` và F1 ≥ 0,85 cho `at_suspicious_typo_matched`, tức bỏ các tấn công dnstwist của thương hiệu chỉ khớp token nguyên hoặc có từ khóa dưới 5 ký tự (công cụ cố ý không khớp lỗi gõ của các tên này). Chỉ số chung vẫn ghi trong `calibration.json` và `benchmark/RESULTS.md` (1.4.0: AUC 0,86, F1 0,8372; 1.3.1: AUC 0,9161).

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
   - *Cập nhật 05/12:* quy tắc hẹp vẫn mất `paypal.net@`, `apple.co@`, `g00gle.com@`, `paypa1.com@` ở `browser`. Quyết định mới nằm ở mục 5, dòng 0.16.
4. Sinh lại `REAL_WORLD.md` và hình reliability **một lần** trên bản ứng viên cuối cùng trước khi gắn tag. Giữ nguyên 203 mẫu của `adversarial.jsonl`, vì `real_world.py` giờ đọc nó như fixture cố định, và sửa phần đầu script đang ghi nó là output.
5. Phát hành 0.16.0: CHANGELOG, version, tag.
6. Quy trình: mọi thay đổi đi qua PR, không push thẳng lên `main`.

### Đã đổi so với đề xuất ban đầu

- **Của Claude:** ghi SHA vào dòng đầu của `dataset.jsonl` → đổi thành file `dataset.meta.json` riêng, vì `calibrate.py` và test coi mọi dòng là một mẫu. Bỏ quy tắc chặn typosquat theo chữ cái đầu, vì `mazon.com` và `pple.com` là tấn công thật trong dataset. Chạy cổng trên cả hai tập host → chỉ chạy một tập.
- **Của Codex:** dựng lại dataset trong CI → kiểm tra offline bằng file meta, cộng với việc dựng lại có review trong PR. Quy tắc sàn userinfo mở rộng → thu hẹp về khớp đúng domain chính thức, và chỉ làm khi cần.

### Hoãn sang 0.17

- Báo nhầm của typosquat với từ thông dụng: 9 host báo nhầm ở profile `browser` trong `REAL_WORLD.md` (`*.cloud.sap`, `hicloud.com`, `xcloud.mn` khớp `icloud`; `email.it` khớp `gmail`; `eoffice.go.th` khớp `office`…). Chạy lại trên 0.16, đóng băng những ca tái hiện được, giữ `mazon.com`/`pple.com` làm ca đối chứng.
- **Đã làm (0.17):** dùng random stream riêng cho từng domain trong `build_dataset.py`. Hiện một luồng ngẫu nhiên dùng chung, nên thêm brand sẽ lấy mẫu lại các brand khác (khi thêm 4 brand ở 1.2.0: 2.702 dòng cũ mất, 4.194 dòng mới). Đổi lại sẽ viết lại toàn bộ dataset một lần và cần cổng riêng.
- **Đã làm (0.17, [benchmark/brand-candidates.md](benchmark/brand-candidates.md)):** nghiên cứu xem thương hiệu nào chiếm phần lớn trong 93,2% host OpenPhish ngoài phạm vi, có rà soát nguồn trước khi xếp hạng, để chọn brand mới theo dữ liệu.
- **Đã làm (0.17), theo cách khác:** đóng băng lại tập host của gate bằng `gate.py hosts` (47.232 host OpenPhish), thay vì dùng `cohorts.jsonl`, một file tạm từ 0.15 không có script trong repo. Xem mục 3.
- **Đã làm (0.17):** xóa các nhánh đã merge.

### Tách riêng

Draft PR #3 (pipe bị đóng) được xử lý độc lập: `main` đã bắt `BrokenPipeError`. Chỉ mở PR tiếp nếu kiểm tra pipe đóng lộ ra thiếu test hoặc thiếu hành vi.

## 5. Lộ trình tới 1.0 (chốt 05/12/2026)

Chốt sau thảo luận Codex ↔ Claude, mỗi bên 5 lượt. **Gemini bị bỏ**: hết quota free tier ngay lượt đầu, người dùng chọn bỏ các lượt còn lại. Bản này thay bản lập sáng cùng ngày, vì bản đó coi 1.0 là thư viện/CLI cho người tích hợp. Chủ dự án đã sửa lại định nghĩa.

### "Sẵn sàng dùng rộng rãi" theo chủ dự án

1. **Dễ cài trên mọi loại máy.** AI có thể tự cài chỉ từ link GitHub, hoặc người dùng cài extension trình duyệt. Người không rành kỹ thuật cũng dùng được để tự chống lừa đảo qua mail, URL, web.
2. **Phạm vi giữ nguyên.** Repo phát hiện tên miền, email, URL và tên hiển thị giả mạo. **Không đọc nội dung** trang hay thư. Domain mới đăng ký mà không giống thương hiệu nổi tiếng thì có **thông báo riêng**. Chạy **nửa online** (sửa 05/12/2026): phần phát hiện luôn chạy offline; chỉ domain không nằm trong danh sách trang phổ biến mới được tra online.

### Hình hài sản phẩm

- **Kênh chính:** extension Chrome trên Windows, macOS, Linux. Edge dùng cùng gói. Firefox, Outlook web và Safari để 1.x. Firefox không có `chrome.offscreen` ([Mozilla WONTFIX](https://bugzilla.mozilla.org/show_bug.cgi?id=1807830)) nên cần background riêng.
- **Engine trong extension:**
  - Thử Pyodide một tuần, chạy đúng lõi Python cùng dữ liệu, đóng gói sẵn. Chrome cho WASM đóng gói với `wasm-unsafe-eval` nhưng cấm code tải từ xa.
  - Giữ Pyodide khi đạt đủ 3 điều kiện: cold start p95 ≤ 1 s (tính từ lần kiểm tra đầu tới khi người dùng thấy phản hồi, sau khi worker khởi động lại); 0 request mạng; host chuẩn hóa, parse status, verdict và finding khớp Python trên golden và fixture WHATWG.
  - Trượt điều kiện nào, hoặc store từ chối runtime, thì port lõi sang TypeScript và kiểm tra khớp với Python trong CI.
  - Python vẫn là bản tham chiếu và là CLI.
- **Ranh giới đọc dữ liệu:**
  - Extension chỉ đọc 3 thứ: URL điều hướng chính; link người dùng chủ động chọn (chuột phải "Kiểm tra link" hoặc dán vào); địa chỉ người gửi và tên hiển thị khi người dùng bật hoặc dán vào.
  - Chấm trong bộ nhớ, không telemetry.
  - `--eml` mặc định chỉ đọc header từ 1.0. Lấy link trong thân thư phải bật bằng cờ riêng.
- **Giao diện:**
  - Tiếng Việt và tiếng Anh.
  - MALICIOUS: trang chặn, nút mặc định là "Quay lại". Chỉ bật sau khi test race redirect đạt, vì sự kiện điều hướng có thể đến sau khi request đã bắt đầu.
  - SUSPICIOUS: badge kèm banner.
  - Domain mới: banner nhẹ, không chặn.
  - Nút "báo nhầm" chép JSON đã lược thông tin vào clipboard.
  - Popup có trang tự kiểm tra.
- **Cài bằng link GitHub:**
  - README → Install để link store lên đầu. `AGENTS.md` trỏ tới cùng hướng dẫn: điều kiện cần, lệnh `pipx` ghim tag GitHub (không dùng PyPI), `--verify`, rồi một phép thử phát hiện offline.
  - AI cài được CLI và mở được trang store. Bấm "Thêm vào Chrome" thì người dùng phải tự làm.
  - Thử trên máy sạch Windows, macOS, Linux với đầu vào chỉ là URL GitHub.

### Cơ chế nửa online và thông báo "domain mới đăng ký"

Chủ dự án chốt ngày 05/12/2026. Cơ chế này thay cho phương án snapshot ngày đăng ký offline, vốn vướng quyền phân phối lại (ví dụ WhoisXML cần văn bản đồng ý, xem [điều khoản](https://newly-registered-domains.whoisxmlapi.com/specifications/v2/datafeed-files)).

1. **Lúc nào cũng chạy offline:** cả 5 engine chấm mọi đầu vào như hiện nay. Cảnh báo giả mạo không bao giờ cần mạng.
2. **Trang phổ biến thì dừng ở bước 1.** Nếu registrable domain nằm trong danh sách trang phổ biến đóng gói sẵn, không có request mạng nào.
   - Danh sách lấy từ CrUX top list, giấy phép CC BY 4.0, cập nhật hằng tháng, không phụ thuộc vào thứ người dùng nhập.
3. **Trang không phổ biến thì tra online qua RDAP** để lấy ngày đăng ký.
   - Địa chỉ máy chủ RDAP của từng TLD lấy từ [IANA bootstrap](https://data.iana.org/rdap/dns.json). Ngày đăng ký là sự kiện `registration`.
   - Nếu domain đăng ký chưa tới N ngày (đề xuất 14 ngày) thì hiện **thông báo riêng, không chặn**.
4. **Chỉ gửi đi registrable domain.** Không gửi đường dẫn, query, userinfo, địa chỉ email hay định danh người dùng.
   - Kết quả được cache cục bộ, có thời hạn.
   - Có công tắc "hoàn toàn offline". CLI mặc định vẫn offline, phải bật tra online bằng cờ riêng (ví dụ `--rdap`).
   - CI không gọi mạng: test dùng phản hồi RDAP đã ghi sẵn.
5. **Khi không tra được** (không có mạng, TLD không có RDAP, máy chủ lỗi hoặc giới hạn tần suất), UI không khẳng định tuổi domain. Chỉ hiện banner nhẹ "trang ít người biết, chưa xác định được ngày đăng ký".

**Độ phủ RDAP với các TLD ưu tiên** (IANA bootstrap bản `2026-12-02`, Claude kiểm tra ngày 05/12):

| TLD | Có máy chủ RDAP? |
|---|---|
| `.com`, `.net`, `.org`, `.xyz`, `.top`, `.dev`, `.app` | Có |
| `.io`, `.vn` | **Không** |

Thử thật với `google.com` trên `rdap.verisign.com` trả về `registration 1997-09-15`. `.vn` cần nguồn khác (WHOIS của VNNIC, chưa kiểm tra điều khoản), để ở 1.x.

**Điểm còn mở, sẽ kiểm tra ở 0.17:**
- **Host thuê trên nền tảng** (`*.pages.dev`, `*.github.io`, `*.web.app`): registrable domain của nền tảng thì phổ biến và lâu năm, nhưng trang con là của người lạ.
  - Cần xác nhận cách `registrable()` xử lý phần private của PSL.
  - Tra RDAP cho trang con là vô nghĩa. Trang con trên nền tảng nên coi là "ít người biết", không tra tuổi.
  - **Đã làm ở 0.17:** `registrable()` giữ phần private của PSL (`x.github.io`). `--rdap` so với PSL chỉ phần ICANN: khác nhau thì là trang con trên nền tảng, không tra.
- **Giới hạn tần suất** của từng máy chủ RDAP: đã đọc điều khoản của các registry lớn, chưa đo thật. `--rdap` ở 0.17 tra tuần tự, mỗi domain một lần mỗi lượt, cache 7 ngày; đo thật để lại trước 0.19.
- **Store review:** extension cần `host_permissions` tới các máy chủ RDAP. Chrome có thể soi kỹ quyền này. Có thể dùng optional permissions.
- **Ngưỡng N ngày và cách đo thông báo:**
  - tỷ lệ lượt truy cập hợp lệ bị thông báo: cận trên 95% ≤ 1%, có báo cáo theo phiên;
  - tỷ lệ domain phishing không thuộc thương hiệu nào được thông báo: ≥ 60%;
  - đo trên mẫu độc lập, tách theo thời gian, mỗi registrable domain đếm một lần.

### Các mốc

| Phiên bản | Nội dung |
|---|---|
| **0.16** | Quy tắc sàn userinfo mở rộng, chỉ ở `browser`: đóng băng `paypal.net@`, `apple.co@`, `g00gle.com@`, `paypa1.com@` cùng ca đối chứng hợp lệ. Chạy cổng URL và cổng host. Sinh lại `REAL_WORLD.md`. Gắn tag. |
| **0.17** | **Đã phát hành 05/12/2026**, trừ phần đo giới hạn tần suất. GitHub Releases có attestation, thay cho PyPI qua Trusted Publishing. Tài liệu tiếng Anh. README Install và `AGENTS.md`. `--eml` chỉ đọc header. PR riêng cho báo nhầm từ thông dụng. **Thiết kế nửa online**: danh sách trang phổ biến từ CrUX, client RDAP có cache và fixture offline, `--rdap` cho CLI, xử lý host thuê trên nền tảng, đo giới hạn tần suất. Viết `docs/data-sources.md` và chính sách riêng tư (chỉ gửi registrable domain). Bắt đầu lấy mẫu cho holdout có nhãn (**đã làm**: `benchmark/holdout.py`, 2.000 + 2.000 host, chưa chấm, chưa rà nhãn). |
| **0.18** | Thử Pyodide rồi chọn engine. CI kiểm tra khớp verdict. Chrome alpha (cài unpacked cho người thử): kiểm tra điều hướng có test race redirect, chuột phải và dán, tự kiểm tra trong popup, giao diện Việt/Anh. |
| **0.19** | Chrome Web Store beta unlisted, gửi sớm vì review như bản công khai, URL đăng trong README. Smoke test trên Edge. Kiểm tra người gửi trong Gmail (bật nếu muốn). Thông báo domain mới qua RDAP cùng danh sách trang phổ biến, có công tắc offline hoàn toàn. Nút báo nhầm. |
| **0.20 RC** | Gửi Edge Add-ons. Thử khả năng dùng: ≥ 8/10 người mới tự cài, tự kiểm tra một người gửi trên màn hình webmail thật, và hiểu đúng cả hai loại thông báo. Chấm holdout một lần theo ngưỡng đã đóng băng. Chạy lại 30 ngày. Ngân sách tốc độ trong extension. |
| **1.0** | Lên Chrome và Edge công khai, đạt mọi điều kiện bên dưới. |
| **1.x** | Firefox, Outlook web, đánh giá Safari, tuổi domain cho `.vn` và `.io` (không có RDAP trong IANA bootstrap). |

**Nếu bị trễ, cắt theo thứ tự:** tích hợp Gmail trước (ô dán đã thay được), rồi đến nút báo nhầm (dùng issue template). Các mốc không chờ nhau.

### Điều kiện ra 1.0

- Extension có mặt trên Chrome và Edge. Đạt bài thử khả năng dùng 8/10.
- Thông báo domain mới (nửa online) qua cổng: lượt hợp lệ bị thông báo ≤ 1% (cận trên 95%), phishing không thuộc thương hiệu nào được thông báo ≥ 60%. Chế độ offline hoàn toàn vẫn chạy đúng mọi phần phát hiện.
- Báo nhầm SUSPICIOUS+ trên CrUX giữ riêng: ≤ 0,30% ở `default`, ≤ 0,05% ở `browser`. Trang chặn MALICIOUS được đo riêng. Có khoảng tin cậy 95%.
- Ngưỡng recall từng lớp đóng băng trước khi mở holdout. Thiếu thì ở lại 0.x.
- Cold start ≤ 1 s, p95 khi đã chạy ≤ 2 ms. Chạy lại 30 ngày: 0 exception, RSS tăng ≤ 10%.
- API, mã thoát và JSON v1 đóng băng, có fixture tương thích. Đã diễn tập rollback.
- Cổng phát hiện giữ nguyên với mọi thay đổi: ≤ 5 domain CrUX mới bị gắn cờ, 0 mất phát hiện.

### Dữ liệu ngoài (đã đọc trang điều khoản)

- **CrUX:** CC BY 4.0 ([nguồn](https://developer.chrome.com/docs/crux/methodology#license)), phải ghi công trong trang About.
- **OpenPhish community feed:** không dùng thương mại; chỉ phân tích hostname và không commit dữ liệu thô.
- **URLhaus:** không phải CC0. Dùng thương mại có thể phải trả phí, và cấm dùng để huấn luyện mô hình AI nếu chưa có đồng ý ([abuse.ch](https://abuse.ch/terms-of-use/)). Chỉ dùng chạy thử cục bộ.
- **PhreshPhish:** CC BY 4.0, nhưng chỉ cho nghiên cứu chống phishing ([trang dataset](https://huggingface.co/datasets/phreshphish/phreshphish)).
- **Tranco:** có dùng dữ liệu Radar theo CC BY-NC, nên quyền phân phối lại chưa rõ. Chưa dùng.
- **RDAP:** giao thức công khai, máy chủ của từng registry lấy từ [IANA bootstrap](https://data.iana.org/rdap/dns.json). Điều khoản của các registry lớn đã đọc ở 0.17, ghi trong [docs/data-sources.md](docs/data-sources.md); khoảng 370 máy chủ nhỏ chưa đọc, giới hạn tần suất thật chưa đo.

### Chủ dự án cần quyết

1. ~~Độ phủ tối thiểu cho thông báo domain mới~~ **Đã chốt 05/12/2026:** chủ dự án đồng ý ưu tiên các TLD trong bảng ở trên (`.com`, `.net`, `.org`, `.xyz`, `.top`; `.io`, `.dev`, `.app` tính theo registrable domain), kèm `.vn` báo cáo riêng nếu có nguồn. Con số phủ cụ thể đo trên mẫu domain mới đăng ký độc lập ở 0.17.
2. ~~Nếu không tìm được nguồn ngày đăng ký~~ **Không còn cần quyết:** chủ dự án chọn cơ chế nửa online (05/12/2026). Ngày đăng ký lấy qua RDAP, chỉ cho domain không phổ biến.

### Đã đổi so với đề xuất ban đầu

- **Codex:** WhoisXML không phân phối lại được nên bị bỏ làm nguồn mặc định. Gmail đổi thành mục cắt đầu tiên. Lên store công khai dời từ 0.18 sang beta unlisted ở 0.19.
- **Claude:** Bỏ "ngày đăng ký không phải điều kiện 1.0", vì chủ dự án đã yêu cầu tính năng này. Thay vào đó tìm nguồn có giới hạn thời gian, trượt thì chủ dự án quyết. Thông báo CrUX đổi từ phương án chính thành phương án thay thế có cổng. Edge chuyển từ chờ 0.20 sang smoke test ngay ở beta. Outlook chuyển sang 1.x.
- **So với bản sáng nay:** bỏ hẳn danh sách "không làm extension, không port". Lọc cảnh báo vẫn để phía người dùng. Dịch vụ host sẵn, mô hình ML và tra DNS/WHOIS trực tiếp vẫn không làm.
