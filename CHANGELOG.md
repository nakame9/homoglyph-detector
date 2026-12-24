# Nhật ký thay đổi

Định dạng theo [Keep a Changelog](https://keepachangelog.com/vi/1.1.0/), đánh số theo [Semantic Versioning](https://semver.org/lang/vi/).

## [Chưa phát hành]

## [0.17.1] - 2026-12-24
### Thêm
- **Brand DB 1.4.0: 48 thương hiệu (trước là 18).** Thêm Trezor, Instagram, Meta, Netflix, NDAX, KuCoin, Robinhood, TikTok, iTrustCapital, Uphold, BlockFi, OpenSea, DANA, Gemini, Verizon, Booking.com, Roblox, Xfinity, MoonPay, Spotify, Steam, imToken, Airbnb, Chase, Kraken, Crypto.com, Docusign, Yahoo, Adobe, Telstra, chọn theo số host phishing ngoài phạm vi trong `benchmark/brand-candidates.md`. Google có thêm `gemini.google`. Nguồn domain chính thức của từng thương hiệu ghi trong file đó; domain hạ tầng chưa có nguồn (`cdninstagram.com`, `yahooapis.com`, `netflix.net`) vẫn ra SUSPICIOUS ở `default`, như `paypalobjects.com` trên bản trước. Trên tập mục tiêu đóng băng trước khi sửa (27.377 host OpenPhish của các thương hiệu mới, `benchmark/brand_targets.py`), profile `default` gắn cờ 14.029 host (trước 31), `browser` 265 (trước 20). Trên mẫu OpenPhish của cổng, `default` gắn cờ 17.152 host (trước 15.581).
- Chưa thêm eBay, SMBC, DHL, Binance, Allegro và Exodus: chúng gắn cờ trang quốc gia của chính hãng hoặc domain chưa xác minh được chủ.

### Thay đổi
- Hiệu chỉnh giữ cố định tỉ lệ tấn công 0,426693 (`TRAIN_PRIOR` trong `benchmark/calibrate.py`) bằng hồi quy có trọng số lớp. Mỗi domain chính thức thêm khoảng 180 tấn công tổng hợp, nên tỉ lệ thô của dataset đổi theo danh sách thương hiệu (0,63 ở Brand DB 1.4.0), kéo theo mọi xác suất và ngưỡng 0,5 / 0,9 của `default`. `calibration.json` ghi thêm `raw_train_prior`. ECE và Brier được đo ở cùng tỉ lệ đó (0,0179 và 0,1078), vì sai số hiệu chỉnh phụ thuộc tỉ lệ tấn công của tập đo.
- `calibration.json` có thêm `roc_auc_typo_matched` và `at_suspicious_typo_matched`, đo trên các thương hiệu có so khớp lỗi gõ: AUC 0,9573, F1 0,9516. Chỉ số chung là AUC 0,86 (0,9161 ở 1.3.1) và F1 0,8372 vì các thương hiệu chỉ khớp token nguyên hoặc có từ khóa ngắn (Meta, Gemini, Crypto.com, Booking.com, NDAX) thêm biến thể dnstwist mà công cụ cố ý không khớp. Test hồi quy giờ áp ngưỡng AUC 0,9 và F1 0,85 cho hai chỉ số mới.
- Cổng chất lượng: ngoại lệ đã được chủ dự án chấp nhận ghi ở mục 3 của `KE-HOACH-PHAT-TRIEN.md` (6 tấn công tổng hợp từng đạt đúng 0,5001 nay ra SAFE, 3 host `xn--clu-*.microsoft` ở `browser` từ MALICIOUS về SUSPICIOUS). Trên mẫu CrUX của cổng, 5 domain mới bị gắn cờ ở `default`, 0 ở `browser`.

### Sửa
- Domain dưới hậu tố dành cho cơ quan nhà nước (`gov`, `gob`, `gouv`, `govt`, `mil`) không còn bị báo là dùng tên thương hiệu: `zsk.trezor.gov.rs` là kho bạc Serbia.
- `ucoin.net` (trang sưu tầm tiền xu) không còn bị coi là lỗi gõ của KuCoin: `coin` vào cùng quy tắc từ thông dụng với `cloud` và `mail`.
- **Pipe bị đóng sớm (`homoglyph-detector ... | head -1`) luôn thoát im lặng với mã 141.** Trước đây output ngắn và `--help` chỉ gặp lỗi lúc Python kết thúc (mã 120 kèm thông báo lỗi), và trên Windows `--json` báo `data error` với mã 3 vì Windows trả `EINVAL` thay cho `BrokenPipeError`. File không mở được vẫn ra mã 3.

### Tài liệu
- **Đo lại trên dữ liệu thật với Brand DB 1.4.0** (`benchmark/REAL_WORLD.md`). Profile `default` gắn cờ 11,0% mẫu phishing ngẫu nhiên (trước là 5,8%). Báo nhầm trên 41.620 domain hợp lệ gần như không đổi (120, trước là 121). Tỷ lệ trong nhóm có từ khóa thương hiệu là 68,2% (trước là 80,9%), vì nhóm này rộng gấp đôi và nhiều từ khóa mới là từ thường.
- `benchmark/real_world.py` fit và đo benchmark tổng hợp ở cùng tỉ lệ tấn công với mô hình production (`TRAIN_PRIOR`); trước đó nó dùng tỉ lệ thô của dataset, nên cột "khi chưa thấy" và ECE không so sánh được với `RESULTS.md`.
- Cập nhật số liệu chép tay trong README và `docs/`. Ghi quyết định không hỏi CentralNic. Sửa các dòng lỗi thời về PyPI và điều khoản RDAP trong kế hoạch.

## [0.17.0] - 2026-12-05
### Thêm
- **`--rdap`: tra ngày đăng ký cho domain ít người biết (nửa online).** Phần phát hiện vẫn offline. Chỉ khi bật `--rdap`, domain không có trong danh sách trang phổ biến (`data/popular-domains.list`, 8.340 registrable domain từ CrUX top 10.000) mới được tra qua RDAP, theo máy chủ trong IANA bootstrap đóng gói (`data/rdap-dns.json`). Chỉ gửi registrable domain. Domain đăng ký chưa tới 14 ngày được thông báo `NEW DOMAIN`, không đổi verdict hay mã thoát. Trang con trên nền tảng thuê (`*.github.io`, `*.pages.dev`) và TLD không có RDAP (`.vn`, `.io`) không bị tra. Kết quả có cache 7 ngày. Chi tiết và chính sách dữ liệu: [docs/data-sources.md](docs/data-sources.md).
- `--rdap` tra mạng tối đa 20 lần mỗi lượt chạy, vì điều khoản của các registry (Verisign, PIR, CentralNic, ZDNS, Google Registry) cấm truy vấn tự động khối lượng lớn. Điều khoản và giới hạn từng máy chủ ghi trong `docs/data-sources.md`. Theo điều khoản: không cache kết quả từ CentralNic (cấm lưu dữ liệu), không tra máy chủ của Nominet (cấm dùng lại dữ liệu khi chưa xin phép).
- **Phát hành qua GitHub Releases** (`.github/workflows/release.yml`). Khi đẩy tag `v*`, workflow kiểm tra tag khớp version, build, cài thử wheel và sdist trong môi trường sạch, ký chứng thực nguồn gốc build SLSA bằng [`actions/attest`](https://github.com/actions/attest), rồi tạo GitHub Release đính kèm các file cùng ghi chú lấy từ CHANGELOG. Không cần tài khoản ngoài GitHub hay token lưu trong repo. Gói không đưa lên PyPI. Cài bằng `pipx install "git+https://github.com/nakame9/homoglyph-detector@<tag>"` hoặc từ file wheel đính kèm.
- `README.en.md`, `docs/integration-en.md` và `AGENTS.md`: trợ lý AI chỉ cần link GitHub là cài được, có bước kiểm tra offline (`--verify` ra mã 0, `xn--pypal-4ve.com` ra mã 2).

### Thay đổi
- **`--eml` mặc định chỉ đọc người gửi** (From, Reply-To, Return-Path: tên hiển thị và địa chỉ), không đọc thân thư. Thêm `--eml-links` để đọc cả link http(s) trong phần text/plain và text/html như trước. Đúng nguyên tắc của lộ trình: công cụ không đọc nội dung, trừ khi người dùng yêu cầu rõ.
- Mẫu issue báo nhầm/bỏ lọt yêu cầu `--integration-json` thay cho `--json`, vì báo cáo đầy đủ chứa nguyên đầu vào (đường dẫn, query, mật khẩu trong URL).
- **Bắt đầu holdout có nhãn cho 1.0** (`benchmark/holdout.py`). 2.000 host phishing OpenPhish xuất hiện lần đầu sau mốc mà mọi tập phát triển dùng (03/11 → 05/12/2026) và 2.000 host từ snapshot CrUX mới hơn (10/11/2026). Mỗi registrable domain một lần, loại mọi domain đã có trong dataset, `adversarial.jsonl` và tập host của gate. Script không chạy bộ phát hiện. File nằm trong `benchmark/.cache` (điều khoản OpenPhish), chỉ commit SHA-256 và số lượng (`benchmark/holdout.meta.json`); `holdout.py check` kiểm tra file chưa đổi. Nhãn lấy theo nguồn, chờ người rà soát.
- **Benchmark: mỗi domain gốc có luồng ngẫu nhiên riêng** (`domain_rng` trong `benchmark/build_dataset.py`). Thêm brand hay domain không còn lấy mẫu lại các brand khác. Dataset được viết lại một lần (3.548 dòng đổi). Calibration fit lại: ROC-AUC 0,9124 → 0,9161, ngưỡng browser 0,8898/0,9855 → 0,8880/0,9852. Cổng chất lượng: không verdict nào đổi trên 86.283 host.

### Sửa
- `benchmark/gate.py hosts` không chạy được: gọi `real_world.load_brands()` không tồn tại, và dựng lại `set` của mọi host phishing cho từng host trong 1 triệu host CrUX (hơn 20 phút ở 100% CPU, nay 12 giây).
- **Bớt báo nhầm typosquat trên từ thông dụng.** Một từ khóa thương hiệu gồm tiền tố ngắn và một từ thường (`icloud` = `i` + `cloud`, `gmail` = `g` + `mail`) không còn bị coi là bị nhái khi lỗi chính tả chỉ thay hoặc bỏ tiền tố bằng chữ cái (`cloud.sap`, `xcloud.mn`, `email.it`). Các lỗi vẫn giữ tiền tố (`cicloud`), có chữ số hoặc dấu gạch (`4cloud`, `i-cloud`, `g-mail`) hay đổi về hình dạng (`lcloud`, `qmail`) vẫn bị bắt. Cổng chất lượng: bớt 5 domain hợp lệ CrUX bị gắn cờ, không mất phish thật hay mẫu adversarial nào; tập mục tiêu `benchmark/targets-v0.17-common-words.jsonl`.
- **Sửa nhãn benchmark (đã review):** 24 hoán vị dnstwist chỉ là từ thường (`cloud.com`, `hmail.com`, `xcloud.microsoft`, `g.mail.com`...) bị loại khỏi `dataset.jsonl` (`NOT_LOOKALIKES` trong `benchmark/build_dataset.py`).
- **Profile `browser`: mục tiêu FPR của MALICIOUS từ 0,05% xuống 0,02%.** Khi bớt báo nhầm, điểm vận hành 0,89 lọt dưới ngân sách 0,05% trên tập train, nên ngưỡng MALICIOUS sẽ tụt bằng ngưỡng SUSPICIOUS (trên tập test FPR 0,1%, vượt mục tiêu). Mục tiêu mới giữ ngưỡng MALICIOUS ở 0,9855, như trước (0,9845).
- **CLI không còn crash khi output chuyển vào thiết bị NUL trên Windows** (`> nul`, `> /dev/null` trong Git Bash). Windows báo NUL là terminal nên stdout giữ bảng mã cũ (cp1252), và emoji trong báo cáo gây `UnicodeEncodeError`: mã thoát thành 1 thay vì 2. CI không bắt được vì job Windows đặt `PYTHONUTF8=1`.


## [0.16.0] - 2026-12-05
### Thêm
- Brand DB 1.3.0 thêm [Telegram](https://telegram.org/) với đối sánh theo token. Trên 302 host phishing Telegram đã cố định, profile default và banking gắn cờ thêm 9 host.
- `--eml` đọc địa chỉ và liên kết từ email cục bộ. `--html` xuất báo cáo lô đã lược dữ liệu riêng tư.
- `evaluate-baseline` chấm dữ liệu gán nhãn offline và kiểm tra khóa ứng viên trước khi chấm holdout.
- Ký manifest bằng Ed25519 và xác minh bằng khóa công khai tin cậy với extra `signing`.
- CI kiểm tra wheel và sdist trên Linux, thêm CPython 3.14 và 3.15.

### Thay đổi
- **Dựng lại benchmark tổng hợp cho Brand DB 1.3.1 và fit lại calibration.** Từ Brand DB 1.3.0 dataset chưa được dựng lại (vẫn từ 1.2.0). Nay có 17.648 dòng (7.583 tấn công, thêm tấn công Telegram). ROC-AUC trên tập test mới 0,9119 (trước 0,9477 trên tập cũ, hai tập khác nhau nên không so trực tiếp). Ngưỡng MALICIOUS của `browser` đổi từ 0,9816 sang 0,9845. Cổng so với `9da8e5e` trên 86.283 host cố định: không mất phát hiện, không thêm báo nhầm CrUX.
- **Domain thương hiệu (hoặc look-alike của nó) trước `@` là MALICIOUS ở profile `browser`.** Sau khi fit lại, các URL như `https://paypal.com@evil.com/`, `https://paypa1.com@evil.com/` chỉ còn 0,9813, dưới ngưỡng `browser` mới, trong khi v0.15.0 cho MALICIOUS. Nay ở `browser`, phát hiện `brand_in_userinfo` mức high (userinfo mang domain hoặc look-alike của thương hiệu được bảo vệ, đích không thuộc thương hiệu được bảo vệ nào) cho MALICIOUS. Hai tập kiểm tra đóng băng trước khi viết code (`benchmark/targets-v0.16-userinfo*.jsonl`): 14/14 tấn công MALICIOUS ở cả ba profile (v0.15.0: 13/14, `t.me` chưa có trong Brand DB), 0/11 URL hợp lệ bị gắn cờ. Đích thuộc thương hiệu khác (`https://paypal.com@apple.com/`) không đổi.
- `benchmark/build_dataset.py` ghim danh sách OpenDNS theo commit và ghi `benchmark/dataset.meta.json`. Test báo lỗi khi `brands.json` đổi mà benchmark chưa dựng lại.
- `benchmark/gate.py` chạy cổng chất lượng: đóng băng tập host, ghi verdict của từng checkout, so sánh và fail khi mất phát hiện ở bất kỳ profile nào.
- Báo cáo web thật đo lại với Brand DB 1.3.1 trên các nguồn đã ghim và bộ mẫu adversarial cố định. Nhóm có từ khóa thương hiệu tăng từ 18.382 lên 19.175 host; toàn bộ 793 host thêm vào đều do từ khóa Telegram, và chỉ 9 trong số đó bị gắn cờ. Vì vậy recall nhóm này giảm từ 84,3% xuống 80,9%, dù số host bắt được tăng từ 15.494 lên 15.503. Recall trên mẫu ngẫu nhiên vẫn 5,8%; báo nhầm trên CrUX không đổi.

### Sửa
- **Brand DB 1.3.1: domain liên kết của Telegram không còn bị báo là giả mạo.** `telegram.me` và `telegram.dog` từng ra SUSPICIOUS (`brand_unofficial`) vì Brand DB 1.3.0 chỉ khai báo `telegram.org`. Nay thêm `t.me`, `telegram.me`, `telegram.dog`, theo [đặc tả deep link của Telegram](https://core.telegram.org/api/links). Cổng web thật không đổi verdict nào.
- Bổ sung bằng chứng thị giác từ chữ số trong token tên miền. Số ca được gắn cờ trong nhóm mục tiêu tăng từ 9/19 lên 15/19 trên cả ba profile.
- Sửa báo nhầm trên hai host hợp lệ đã rà soát. Trong lần so sánh với v0.15.0, không phát sinh báo nhầm trên 41.620 host CrUX và không mất phát hiện ở cả hai ngưỡng trên các tập OpenPhish, tổng hợp và adversarial.

## [0.15.0] - 2026-12-01
### Thêm
- **Brand DB 1.2.0: thêm USPS, Ledger, Coinbase, MetaMask.** Nguồn domain chính thức: `usps.com` và `coinbase.com` (ô Website trong infobox Wikipedia tiếng Anh), `ledger.com` (ô "Site web" trong Wikipedia tiếng Pháp), `metamask.com` và `metamask.io` (`metamask.io` chuyển hướng 301 sang `metamask.com`; `portfolio.metamask.io`, `developer.metamask.io` vẫn được chính trang dùng). Cổng web thật: thêm 702 host phishing OpenPhish bị bắt ở profile default, không mất tấn công; 1 domain CrUX mới bị gắn cờ (`www.conibase.com.br`). Benchmark tổng hợp và calibration tạo lại. Sau khi fit lại, 5 ca lừa bằng userinfo (`https://paypal.com@evil.com/`) lên MALICIOUS ở profile `browser`.
- Telegram **chưa** thêm: từ khóa `telegram` làm 5 domain CrUX hợp lệ bị gắn cờ (`letelegramme.fr`, `telegraf.com.ua`, `telegramvpn.org`...), vượt cổng 5 domain khi gộp với các brand trên.
### Sửa
- Workflow Unicode cài phụ thuộc trước khi cập nhật dữ liệu.
- Báo cáo tích hợp áp dụng quy tắc host của URL `file:`. Dạng file cục bộ với `localhost` hoặc ký tự ổ đĩa Windows có đích `null`.
- CLI trả mã 3 khi tham số không hợp lệ. Mã 2 dành cho kết luận MALICIOUS.
- Benchmark web thật dùng Brand DB đi kèm. Khóa cache tính cả nội dung Brand DB và phiên bản Python, IDNA, PSL.
- Host URL quá dài trả `unsupported/too_long` trước bước phân tích địa chỉ IP. CLI tiếp tục xử lý các dòng sau trong lô.
- CLI đọc và ghi UTF-8 qua pipe kể cả khi bảng mã mặc định của hệ thống khác UTF-8.
- **Thương hiệu tên ngắn được bảo vệ khỏi combosquat.** `zalo-login.com`, `momo-wallet.com` từng ra SAFE vì từ khóa dưới 5 ký tự bị bỏ qua. Nay từ khóa ngắn là cả một token (tách bằng dấu chấm/gạch) đứng cùng một từ mồi (`login`, `verify`, `wallet`...) ra `brand_in_host`. `momo-sushi.com`, `zalora.com` vẫn SAFE. Calibration fit lại. Cổng web thật: 0 domain CrUX mới bị gắn cờ, không mất tấn công; thêm 4 ca adversarial và 21 tấn công tổng hợp bị bắt.
- **Lookalike thị giác ở subdomain không còn bị bỏ qua.** `paypai.example.org`, `clropbox.example.org` từng ra SAFE vì engine visual chỉ đọc nhãn của domain đăng ký. Nay đọc cả nhãn subdomain (chỉ với từ khóa từ 5 ký tự, chỉ trên domain không chính thức). Cổng web thật: 0 domain CrUX mới bị gắn cờ, không mất tấn công; thêm 5 host phishing thật bị bắt ở profile default (13 ở browser).
### Thay đổi
- **`skeleton()` nay đúng transform UTS #39: phân biệt hoa/thường và idempotent.** Trước đây hàm hạ chữ thường ở cuối, nên `skeleton("M")` là `"m"` còn `skeleton("m")` là `"rn"`, và gọi hai lần cho kết quả khác. Nay `skeleton("M") == "M"`. Ai cần so sánh không phân biệt hoa/thường như trước thì dùng hàm mới `domain_skeleton()`.
- **`domain_skeleton()`**: lặp `skeleton()` rồi hạ chữ thường đến khi không đổi. Giữ các va chạm người đọc tên miền thấy (`0`/`o`, `1`/`l`, `I`/`l`, `M`/`rn`), luôn chữ thường và idempotent. Mọi engine và trường `skeleton` của báo cáo dùng hàm này. Calibration và golden corpus không đổi. Có cache giới hạn 4096 mục, nên phân tích nhanh hơn khoảng 35% trên máy đo (0,97 → 0,63 ms/domain).

## [0.14.0] - 2026-11-30
### Sửa
- **Host opaque không còn bị giải mã rồi đưa vào allowlist.** `git://%70aypal.com/` trước đây được đọc là `paypal.com` và ra SAFE, dù trình duyệt giữ nguyên host `%70aypal.com`. Mọi URL có scheme không đặc biệt (không phải http, https, ws, wss, ftp, file) nay ra `unsupported/opaque_host`, SUSPICIOUS, host giữ đúng như viết.
- **Ký tự mới hơn Unicode của Python không còn bị báo là lỗi bidi.** Bảng Unicode đi kèm mới hơn cơ sở dữ liệu Unicode của Python (3.13 là 15.1), nên `https://ᲊ.com/` từng ra `rejected/invalid_bidi`. Nay ra `unsupported/unicode_newer_than_runtime` cho URL, domain và email, kiểm tra trước khi gọi IDNA.
- **Báo cáo tích hợp giữ đích của host mà trình duyệt chấp nhận.** `https://example_.com/` và `https://☃.com/` từng có `host=null`. Nay `host` là host ASCII trình duyệt tra DNS (`example_.com`, `xn--n3h.com`), còn chẩn đoán IDNA2008 vẫn nằm trong `findings`.
- **Ký tự điều khiển C0 và dấu cách ở hai đầu URL bị bỏ như trình duyệt** (WHATWG). `"\x00\x1b http://example.com/\x1f "` nay đọc được host `example.com`. Domain và email có ký tự điều khiển vẫn bị từ chối như trước.
- **Brand DB 1.1.0: thêm domain chính thức của thương hiệu sẵn có.** `amazon.co.jp` (Amazon; bản ghi JPRS whois ghi tổ chức là Amazon, Inc.) và `cloud.microsoft` (Microsoft; Microsoft Learn nêu Microsoft là registry operator và registrant duy nhất của `.microsoft`). Hết báo nhầm `amazon.co.jp` (từng là known issue của golden corpus) và `admin.cloud.microsoft` (báo nhầm còn lại ở profile `browser` trên web thật).
- **Port quá dài không còn làm sập cả lô.** `https://example.com:` + 4.301 chữ số vượt giới hạn chuyển chuỗi thành số của Python và ném `ValueError`. Nay ra `rejected/invalid_port`. Số 0 đứng đầu vẫn hợp lệ (`:000…080` là port 80), kể cả trong `--integration-json`.
- **Punycode có ký tự chưa gán cạnh ZWJ/ZWNJ** (`https://xn--zva847l.com/`) làm `idna.valid_contextj` ném `ValueError`. Nay ra `rejected/invalid_joiner`.
- **File đầu vào không phải UTF-8** (`-f`, kể cả stdin) trả mã 3 với một dòng `data error` trên stderr và không in dòng kết quả nào, thay vì traceback với mã 1.
- **Pipe bị đóng không còn là lỗi dữ liệu.** `homoglyph-detector ... | head -1` trước đây in `data error: [Errno 32] Broken pipe` và trả mã 3. Nay CLI thoát im lặng với mã 141 (128 + SIGPIPE, như shell báo), nằm ngoài hợp đồng mã 0–3.
### Thêm
- **Schema tích hợp v1** qua `--integration-json` và `Report.to_integration_dict()`: xuất đích chuẩn hóa, trạng thái parse, verdict và mã finding; bỏ userinfo, path, query, fragment và văn bản chẩn đoán. Xem [hợp đồng tích hợp](docs/integration.md).
- **Chuẩn bị baseline offline** qua `benchmark/real_world.py prepare-baseline`: nhận URL có nhãn độc lập, giữ lure userinfo đã xác nhận, gộp theo PSL, chia theo ngày và lấy mẫu có seed. Manifest ghi provenance, số mẫu và SHA-256; chưa kèm dữ liệu thật đủ điều kiện B1.

## [0.13.2] - 2026-11-19
Gộp hai mốc 0.13.1 (sửa lỗi mất tín hiệu) và 0.13.2 (độ bền và nền tảng) của lộ trình; 0.13.1 không phát hành riêng.
Thay đổi hành vi cần lưu ý khi tích hợp: đầu vào chưa đánh giá được (URL bị browser từ chối, đầu vào rỗng, quá dài, host có ký tự điều khiển) ra SUSPICIOUS với `parse_status` khác `ok` và mã thoát 1; lô vượt ngân sách trả mã 3.
### Sửa
- **Dữ liệu đã ghim giữ nguyên SHA-256 trên Windows.** Checkout giữ LF và bước tạo manifest dùng cùng thứ tự tệp trên Windows và Linux. CI kiểm thử cả wheel cài riêng trên Windows.
- **Brand DB không hợp lệ trả mã thoát 3** nếu UTF-8 lỗi, ID sai kiểu hoặc khai báo SHA-256 thiếu mã.
- **Brand DB chuẩn hóa A-label và U-label** trước khi so allowlist, đối chiếu Public Suffix List và kiểm tra domain trùng.
- **Đọc URL như browser (WHATWG).** Scheme đặc biệt bỏ qua mọi dấu `/` và `\` sau dấu `:`. Vì vậy `https:///paypаl.com/`, `https:/…` và `https:…` (chữ `а` Cyrillic) không còn mất host. `paypаl.com/?q=https://x.org/` không còn bị coi là URL có scheme. Tab và xuống dòng trong URL bị bỏ qua. Ba ca này trước đây ra SAFE, nay ra MALICIOUS.
- Port được tách trên authority gốc, trước khi giải mã host. `https://paypal.com%3A443/` không còn được nhận là domain chính thức của PayPal.
- Userinfo chứa đường dẫn đã giải mã (`https://paypal.com%2Flogin@evil.com/`, cả `%3F` và `%5C`) trước đây ra SAFE. Nay vẫn nhận ra `paypal.com` và ra MALICIOUS, finding nêu đúng thương hiệu và đích `evil.com`.
- **Userinfo mang thương hiệu khác host đích (P2).** Allowlist chỉ miễn kiểm tra giả mạo trên host đích. `https://paypal.com@apple.com/` trước đây ra SAFE, nay có finding `brand_in_userinfo` (medium, `detail.destination_brand`) và ra SUSPICIOUS ở `default`, MALICIOUS ở `banking` (một ngưỡng chung), SAFE ở `browser`. Userinfo cùng thương hiệu (`www.paypal.com@paypal.com`) và username thường (`john.doe@`, `user:pass@`) không bị báo.
- **Host của domain hoặc email chứa ký tự điều khiển** (C0 như ESC, DEL, C1) trước đây ra SAFE. Nay có trạng thái `rejected/forbidden_code_point` và ra SUSPICIOUS ("cần xem lại"), giống URL bị browser từ chối. Ký tự điều khiển trong tên hiển thị hoặc phần local của email không đổi verdict, vì báo cáo đã hiển thị chúng an toàn.
- **Đầu vào không còn điều khiển được terminal.** Báo cáo văn bản hiển thị ký tự điều khiển (C0 như ESC, CR, LF; DEL; C1), ký tự định dạng (bidi, zero-width, tag), ký tự ngắt dòng hay đoạn Unicode và mọi ký tự default-ignorable dưới dạng `<U+XXXX>`. Quy tắc này áp dụng cho mọi trường lấy từ đầu vào hoặc Brand DB: input, decoded, a-label, `skeleton` (trước đây in thô), finding, thông báo lỗi và dòng `brands:` của `--version`. Vì vậy chuỗi ANSI CSI, OSC 8 hay CRLF chèn vào input không thể xóa màn hình, tạo link giả hay giả một dòng kết luận. `--json` thay các ký tự này bằng escape `\uXXXX`. JSON vẫn hợp lệ và `json.loads` trả về đúng giá trị gốc.
### Thêm
- **Ngân sách cho cả lô CLI.** Lô vượt 256 đầu vào hoặc 65.536 điểm mã Unicode trả mã 3 và không xuất kết luận.
- **`Report.parse_status` / `parse_reason`.** URL mà browser từ chối (port sai, `%40` hay `%3A` trong host, IPv4 hoặc IPv6 không hợp lệ, ký tự IDNA không cho phép, ZWJ/ZWNJ sai ngữ cảnh) và đầu vào rỗng có trạng thái `rejected`. Đích của các đầu vào này không được chấm điểm. Verdict là SUSPICIOUS ("cần xem lại"), mã thoát `1`, không bao giờ SAFE. Lỗi cú pháp không còn làm tăng verdict: `https://g00gle.com:abc/` đổi từ MALICIOUS sang SUSPICIOUS. CLI in dòng `parse`.
- Ngoại lệ: ký tự điều khiển định dạng bidi (U+202A–U+202E, U+2066–U+2069) trong host bị từ chối vẫn được chấm, chỉ từ bằng chứng đó và theo ngưỡng của policy đang dùng. URL `https://apple.com/` có U+202E chèn trước host vẫn là MALICIOUS ở cả ba profile.
- **Host là địa chỉ IP** không đi qua các engine tên miền. Dạng chuẩn (`192.168.1.1`, `[::1]`) có finding `ip_host` (info). IPv4 viết lạ (`0x7f.1`, `2130706433`, `0177.0.0.1`, `127.1`) được chuẩn hóa về `127.0.0.1`, có finding `ip_obfuscated` và ra SUSPICIOUS.
- Test đối chiếu với 418 ca URL tuyệt đối trong `urltestdata.json` của web-platform-tests (commit `bff876f9`). Kết quả khớp toàn bộ.
- `--base-rate`: `probability_at_base_rate` là `null` với đầu vào chưa chấm điểm. Trước đây CLI dạng văn bản có thể gặp `TypeError`.
- **Giới hạn độ dài đầu vào.** Phần các engine quét (host, tên, userinfo, phần local của email) tối đa 272 điểm mã Unicode. Toàn bộ đầu vào tối đa 8.192 điểm mã. Đầu vào vượt giới hạn được gửi xem lại (`unsupported/too_long`) trước khi chạy các engine. URL dài với host ngắn vẫn được chấm như thường, nên thêm query dài không che được một URL giả mạo. CLI bỏ phần dư của dòng dài khi đọc file hoặc stdin và không đưa đầu vào dài vào báo cáo.

## [0.13.0] - 2026-11-08
### Thêm
- **Phát hiện lừa bằng userinfo của URL** (`https://paypal.com@evil.com/`, cả dạng `paypal.com:x@`, `paypal.com／@` với gạch chéo fullwidth): finding `brand_in_userinfo` (combosquat, high) khi phần trước `@` là domain hoặc tên của thương hiệu; `userinfo_domain` (idna, medium) khi phần đó trông như một host khác host thật. `Context.userinfo` giữ phần userinfo đã percent-decode.
### Sửa
- URL không có scheme nhưng có userinfo (`paypal.com@evil.com/login`) bị coi là email với host `evil.com/login`; nay đọc như URL, host `evil.com`, giống thanh địa chỉ của browser.
- Golden corpus: bỏ 2 `known_issue` userinfo, thêm 4 ca (`url_edge` 9/9 trên profile default).

## [0.12.0] - 2026-11-03
### Thay đổi
- **Visual similarity không còn tự quyết định MALICIOUS.** MALICIOUS cần ít nhất một bằng chứng mức medium trở lên không dựa trên hình ảnh; nếu không, kết luận dừng ở SUSPICIOUS (`Report.verdict_note`). Áp dụng ở mọi profile.
- Cặp ASCII trong `confusables.txt` (`rn`/`m`, `0`/`o`, `1`/`l`) được xếp là bằng chứng hình ảnh (phụ thuộc font), không phải bằng chứng Unicode. `rnicrosoft.com`, `g00gle.com`, `5hopee.vn`, `vvhatsapp.com` chuyển từ MALICIOUS sang SUSPICIOUS.
### Thêm
- Mỗi finding có `evidence` (`unicode_confusable`, `visual_similarity`, `brand_impersonation`, `protocol`); bằng chứng thương hiệu có `detail.basis` (`unicode`, `visual`, `spelling`, `name`). `Report.evidence` tóm tắt theo loại; CLI in dòng `evidence` và `note`.
- Đo chi phí và lợi ích: benchmark tổng hợp (recall MALICIOUS default 63,5% → 55,9%, FPR không đổi) và web thật (báo nhầm MALICIOUS banking 122 → 119 trên 41.620 domain, 2–3 / 9.377 phishing trong phạm vi hạ xuống SUSPICIOUS).

## [0.11.0] - 2026-11-03
### Thêm
- Đánh giá thực tế (`benchmark/real_world.py`, `benchmark/REAL_WORLD.md`): 271.231 host phishing thật từ lịch sử OpenPhish (10/2024 → 11/2026), 41.620 domain hợp lệ quốc tế từ Chrome UX Report top 1 triệu, temporal validation (mốc 01/05/2026), leave-one-technique-out, 203 biến thể adversarial từ 11 kỹ thuật mới, Brier / ECE / reliability diagram.
- Hiệu chỉnh theo tỷ lệ tấn công của môi trường (Bayes prior shift): `--base-rate`, `analyze(base_rate=...)`, `Report.probability_at_base_rate`; `calibration.json` lưu `train_prior`.
- README tách số liệu thực tế khỏi số liệu benchmark tổng hợp; lộ trình theo các lỗ hổng đo được.
### Sửa
- Chữ Latin có dấu / chữ ghép (`mæglerhuset.dk`, `borsaekranı.com`) bị coi là whole-script look-alike: báo nhầm trên IDN hợp lệ từ 0,3% xuống 0,1% (profile `browser`: 0,2% → 0%). Phát hiện nhờ dữ liệu thật.

## [0.10.1] - 2026-11-03
### Sửa
- Test `test_documented_differences[Ⱥ.com]` thất bại trên Python 3.10.20 và 3.12.3: codec IDNA2003 của CPython cho kết quả khác nhau theo bản vá với ký tự thêm sau Unicode 3.2. Thay bằng test chấp nhận cả hai hành vi và kiểm tra engine báo đúng theo bản đang chạy.
### Thêm
- CI chạy đủ Python 3.10, 3.11, 3.12, 3.13 (trước đây chỉ 3.10 và 3.13), và một job cài đúng phiên bản thấp nhất cho phép của mọi phụ thuộc (`uv --resolution lowest-direct`).
- README ghi bảng phiên bản phụ thuộc đã kiểm chứng và lý do của mức tối thiểu `idna>=3.20`.

## [0.10.0] - 2026-10-31
### Thêm
- Property-based testing và fuzzing Unicode với Hypothesis (`tests/test_properties.py`); profile `dev` / `ci` / `deep`.
- Differential testing IDNA2003 (codec của Python) và IDNA2008 + UTS #46 (`tests/test_idna_differential.py`).
- Golden corpus 142 ca cho 10 nhóm bắt buộc và regression snapshot (`tests/golden/`); lỗi đã biết chạy dưới dạng xfail nghiêm ngặt.
- Engine `idna` báo `idna_differential` khi phần mềm IDNA2003 và trình duyệt dẫn tới hai domain khác nhau (`faß.de`, `Ⱥ.com`).
- Đo FNR, độ trễ phát hiện (p50 / p95 / p99, thông lượng), kết quả golden theo nhóm và mục tiêu kỹ thuật trong `RESULTS.md`; test ngân sách độ trễ.
- `docs/testing.md`.
### Sửa
- URL `https://evil.com\@paypal.com/` được hiểu là `paypal.com` trong khi trình duyệt vào `evil.com` (vượt bộ lọc); host được tách theo WHATWG: `\` như `/`, giải mã `%2e`.
- URL chứa `／`, `＠`, `：` fullwidth hoặc `[` làm crash (từ chối dịch vụ khi xử lý hàng loạt).
- `paypal.com/login`, `paypal.com:443`, `//paypal.com/x` bị coi là domain không hợp lệ.
- Latin + chữ Nhật / Trung / Hàn (mức Highly Restrictive) bị coi là trộn script.
- Từ Cyrillic trông như Latin dưới TLD cùng script (`орех.рф`) bị chặn; nay theo chính sách IDN của Chromium.

## [0.9.0] - 2026-10-31
### Thêm
- Domain Risk Scoring theo môi trường: profile rủi ro `default`, `banking`, `browser`, chọn ngưỡng trên tập train theo mục tiêu tỷ lệ báo nhầm và đo lại trên tập test.
- Ngân sách báo nhầm riêng: `--max-fpr S,M` (CLI) và `custom_profile()` (thư viện), dựa trên đường cong vận hành lưu trong `calibration.json`.
- `--profile`, biến môi trường `HOMOGLYPH_PROFILE`, `--profiles`; trường `profile` và `thresholds` trong báo cáo.
- `docs/risk-scoring.md`; bảng profile và điểm vận hành trong `benchmark/RESULTS.md`.
### Thay đổi
- `analyze()` nhận tham số `policy`; `calibration.json` thay `thresholds` bằng `profiles`, `operating_points`, `operating_curve`.

## [0.8.0] - 2026-10-31
### Thay đổi
- Tổ chức lại repo để dễ quản lý: mỗi engine một file trong `src/homoglyph_detector/engines/` (trước đây gộp trong `engines.py`); hành vi và trọng số hiệu chỉnh giữ nguyên.
- README viết lại bằng tiếng Việt, ngắn gọn; tài liệu chi tiết chuyển sang `docs/` (kiến trúc, kỹ thuật, brand database, benchmark, hướng dẫn bảo trì và tra cứu lỗi).
- Báo cáo `benchmark/RESULTS.md` sinh bằng tiếng Việt.
### Thêm
- `CHANGELOG.md`, `CONTRIBUTING.md`, mẫu issue (báo lỗi, báo nhầm / bỏ lọt, đề xuất thương hiệu) và mẫu pull request có danh sách kiểm tra.

## [0.7.0] - 2026-10-31
### Thêm
- Brand Intelligence Database: thương hiệu nằm trong JSON có schema và version; database của tổ chức nạp qua `--brands` hoặc `HOMOGLYPH_BRANDS`, gộp theo `id`.
- Kiểm tra hợp lệ: cấm hậu tố công cộng làm domain chính thức, cấm một domain thuộc hai thương hiệu.
- Kiểm tra toàn vẹn: mọi file dữ liệu ghim SHA-256 trong `data/MANIFEST.json`; dữ liệu bị sửa thì dừng với mã thoát 3. Ghim database ngoài bằng `path#sha256=HEX`.
- `scripts/seal_data.py` bắt buộc tăng version khi `brands.json` đổi; `--verify`, `--version`; trường `brand_db` trong báo cáo.

## [0.6.0] - 2026-10-31
### Thêm
- Detection engine nhiều lớp: 5 engine độc lập (unicode, idna, brand, combosquat, visual), mỗi engine trả điểm và bằng chứng.
- Tầng hợp nhất logistic regression đã hiệu chỉnh: xác suất, risk 0–100, verdict.
- Benchmark 15.805 domain từ nguồn độc lập (dnstwist, OpenDNS top 10k); CI kiểm tra hiệu chỉnh tái tạo được.
### Sửa
- Rò rỉ "punycode = tấn công", khoảng cách typosquat trên skeleton, lỗi hoán vị, homoglyph có dấu, đếm trùng bằng chứng (phát hiện nhờ benchmark).

## [0.5.0] - 2026-10-31
### Thêm
- ASCII Visual Confusable Detection: thay ký tự (5→s), thay cụm ký tự (vv→w, cl→d), chấm điểm độ giống hình ảnh. Thêm WhatsApp, Dropbox.

## [0.4.0] - 2026-10-31
### Thêm
- Kiểm tra IDNA2008 (strict + UTS #46), round-trip A-label / U-label, độ dài, bidi rule, CONTEXTJ / CONTEXTO.
- Public Suffix List (`publicsuffixlist`) thay cho bảng đoán đuôi tên miền.

## [0.3.0] - 2026-10-31
### Thêm
- Phát hiện bidi control và default-ignorable từ dữ liệu Unicode chính thức.
- Script cập nhật dữ liệu Unicode có kiểm tra phiên bản, test tương thích dữ liệu, workflow kiểm tra hằng tháng.
- Báo cáo in ký tự ẩn dạng `<U+XXXX>`.

## [0.2.0] - 2026-10-31
### Thêm
- Đầy đủ UTS #39: Script_Extensions, resolved script set, restriction level, phân loại single / mixed / whole-script confusable, trộn hệ chữ số, hidden overlay.

## [0.1.0] - 2026-10-31
### Thêm
- Bản đầu tiên: giải mã punycode, skeleton UTS #39, so khớp thương hiệu có allowlist, CLI, JSON, test, CI.
