# Kế hoạch phát triển homoglyph-detector

Kế hoạch chung, chốt sau 3 lượt thảo luận mỗi bên giữa Claude và Codex (21/11/2026), dựa trên review mã nguồn v0.13.2.

> **Lưu ý:** lúc review, máy không có Python nên các lỗi dưới đây được tìm bằng cách đọc mã (Claude đã đối chiếu lại #1 và #8). Sau đó các lỗi đã sửa (#1, #2, #5, #6, #7, #9) đều có test hồi quy chạy thật trên CI. Các lỗi còn mở đã chạy lại trên `main` (Python 3.13, 30/11/2026): `paypai.example.org`, `clropbox.example.org`, `zalo-login.com`, `momo-wallet.com` đều ra SAFE; `skeleton("M")="m"` nhưng `skeleton("m")="rn"`.

## 1. Các lỗi đã tìm thấy

| # | Mức | Lỗi | Vị trí | Input tái hiện | Trạng thái |
|---|---|---|---|---|---|
| 1 | Cao | Port số quá dài làm `int()` ném `ValueError`, dừng cả batch | `context.py:177` | `https://example.com:` + `9`×4301 | ✅ v0.13.3 |
| 2 | Cao | Punycode có ký tự chưa gán trước ZWJ làm `idna.valid_contextj` ném lỗi | `context.py:153` | `https://xn--zva847l.com/` | ✅ v0.13.3 |
| 3 | Cao | Lookalike thị giác nằm ở subdomain bị bỏ qua | `engines/brand_engine.py:21`, `engines/visual_engine.py:15` | `paypai.example.org`, `clropbox.example.org` | ✅ chưa phát hành |
| 4 | TB | Thương hiệu 4 ký tự không được bảo vệ khỏi combosquat | `engines/combosquat_engine.py:43` | `zalo-login.com`, `momo-wallet.com` | ✅ chưa phát hành |
| 5 | TB | Host trình duyệt chấp nhận nhưng IDNA2008 strict từ chối thì mất destination trong output tích hợp | `context.py:230` | `https://example_.com/` → `host=null` | ✅ v0.14.0 |
| 6 | TB | Host opaque (scheme không đặc biệt) bị percent-decode và đưa vào allowlist | `context.py:176`, `:219` | `git://%70aypal.com/` → `paypal.com` | ✅ v0.14.0 |
| 7 | TB | Bảng Unicode 18 đóng gói kèm khác với Unicode của runtime Python (3.13 = 15.1), gây `invalid_bidi` sai | `context.py:151`, `:156` | `https://ᲊ.com/` | ✅ v0.14.0 |
| 8 | TB | `skeleton()` không nhất quán hoa/thường và không idempotent | `unicode_data.py:110` | `skeleton("M")="m"`, `skeleton("m")="rn"` | ✅ chưa phát hành |
| 9 | Thấp | File input không phải UTF-8 hợp lệ gây traceback (exit 1) thay vì exit 3 | `cli.py:120`, `:198` | file chứa byte `FF` | ✅ v0.13.3 |

Đã biết từ trước: `amazon.co.jp` bị báo nhầm là combosquat. ✅ Đã sửa trong Brand DB 1.1.0 (v0.14.0).

Dữ liệu đóng gói: cả 9 file khớp SHA-256 và kích thước trong `MANIFEST.json`, các bảng range không chồng lấn. Không thấy regex nào có nguy cơ ReDoS.

## 2. Nguyên tắc chung (đã thống nhất)

1. **Chạy thật trước, sửa sau.** Mỗi lỗi phải có test hồi quy thất bại trên CI (`.github/workflows/ci.yml`: pytest trên Python 3.10–3.13 Linux và 3.13 Windows) trước khi sửa.
2. **Bất biến không crash, nhưng hẹp.** Với cấu hình hợp lệ và dữ liệu nguyên vẹn, mọi chuỗi input đều trả về `Report` (kể cả `rejected`/`unsupported`). Dữ liệu hỏng và cấu hình sai vẫn ném lỗi. Không dùng `except Exception` để che lỗi lập trình.
3. **Giữ nguyên ý nghĩa trạng thái.** `rejected` nghĩa là trình duyệt từ chối. `unsupported` nghĩa là công cụ không chấm điểm. Không gọi input `unsupported` là "browser rejected".
4. **Thêm parse reason mới thì đổi đồng bộ** `REASONS`, nhánh/thông điệp trong `analyzer.py`, serialize tích hợp, tài liệu và test, tất cả trong cùng PR.
5. **Giữ redaction** ở mọi đường lỗi mới: không đưa credential, query string hay byte thô không hợp lệ vào output có cấu trúc.
6. **Mỗi PR thay đổi ngữ nghĩa tự đồng bộ artifact.** PR nào đổi cách chấm điểm hoặc brand DB phải kèm calibration, `MANIFEST.json` và snapshot mới, không dồn đến cuối milestone. Vẫn chạy validate tổng hợp trước mỗi release.

## 3. Cổng chất lượng cho mọi thay đổi phát hiện

Áp dụng cho các mục trong v0.15 và cho việc thêm brand. Đo trên **verdict thật của `analyze()`** (đã tính evidence cap và parse status, không dùng xác suất thô), cho từng profile, tách riêng SUSPICIOUS+ và MALICIOUS:

- Tập domain hợp lệ CrUX đã ghim (`benchmark/real_world.py`): **≤ 5 domain hợp lệ mới bị gắn cờ** (tính tuyệt đối), và PR phải liệt kê từng domain đó.
- Tập tấn công cố định: **không mất tấn công nào đã phát hiện trước đó**. Ngoại lệ là sửa nhãn đã được review, và phải ghi lại.
- Tập con mục tiêu của tính năng phải **tăng recall ≥ 1 điểm phần trăm**, nếu không thì không ship.
- Tập con mục tiêu phải được **đóng băng trước khi code**. `adversarial.jsonl` hiện chưa phủ thay thế thị giác ở subdomain, nên cần bổ sung trước.

## 4. Lộ trình

### Phát hành v0.13.3 + v0.14.0

Cả hai đã merge vào `main` nhưng `pyproject.toml` vẫn là `0.13.2`, tag mới nhất là `v0.13.2`, và CHANGELOG gộp mọi thay đổi vào `[Chưa phát hành]`. Phát hành gộp thành một bản **0.14.0** (CHANGELOG hiện không tách được hai bản). Đã bump version (`pyproject.toml`, `__init__.py`) và đổi `[Chưa phát hành]` thành `[0.14.0] - 2026-11-30`. Đã kiểm tra trên Python 3.13 (Windows): 1180 passed, 1 skipped (golden known issues rỗng), `seal_data.py --check` đạt. Còn lại: commit, tag `v0.14.0`, push.

### v0.13.3 — Ổn định (patch, không đổi calibration) — ✅ đã merge (PR #4), chưa phát hành

Đã sửa #1 (cả `url_metadata()`), #2 và #9, kèm test hồi quy và Hypothesis. Suite chạy trên Python 3.13: 1158 passed, 1 xfailed.

| Việc | Công sức | File |
|---|---|---|
| Chạy test suite hiện có trên CI làm baseline, thêm test tái hiện #1, #2, #9 | S | `tests/test_input_limits.py`, `tests/test_url_whatwg.py` |
| Sửa #1: giới hạn số chữ số port trước `int()`, giữ `rejected/invalid_port` | S | `context.py` |
| Sửa #2: xử lý `ValueError` của `valid_contextj` thành `invalid_joiner` | S | `context.py` |
| Sửa #9: file/stdin không phải UTF-8 thì exit 3, một dòng stderr đã escape, **không có dòng stdout nào**. Lỗi input đã biết trên dòng đã decode được thì vẫn chạy tiếp batch | S | `cli.py` |
| Mở rộng Hypothesis: port không giới hạn, nhãn `xn--` trong URL `http://`, chuỗi > 80 ký tự | S | `tests/test_properties.py` |

### v0.14.0 — Đúng destination + dữ liệu thương hiệu — ✅ đã merge (PR #5), chưa phát hành

Đã làm #5, #6, #7 và brand giai đoạn 1 (`amazon.co.jp`, `cloud.microsoft`). Sửa thêm: bỏ C0/space ở hai đầu URL; nhãn của domain có đuôi là thương hiệu không dùng để so chính tả. Gate web thật đạt (domain hợp lệ MALICIOUS 9 → 8, phishing MALICIOUS giữ nguyên).

| Việc | Công sức | File |
|---|---|---|
| #5: lưu destination theo trình duyệt tách khỏi chẩn đoán IDNA2008 strict. Test differential so cả hostname canonical | M | `context.py`, `analyzer.py`, `engines/idna_engine.py`, `tests/test_url_whatwg.py`, `tests/test_integration.py` |
| #6: scheme không đặc biệt trả về `unsupported` với reason riêng, không decode/allowlist | S | `context.py`, `analyzer.py`, docs |
| #7: chẩn đoán `unsupported` riêng khi runtime không hiểu ký tự mà bảng đóng gói biết, kiểm tra **trước** khi gọi `idna`. Ghi rõ giới hạn phiên bản Python | S | `context.py`, `unicode_data.py`, `tests/test_unicode_data.py`, docs |
| Brand giai đoạn 1: bổ sung domain chính thức cho thương hiệu sẵn có (`amazon.co.jp`, `cloud.microsoft`...), sửa FP đã biết | M | `data/brands.json`, `tests/golden/corpus.jsonl`, artifact |

### v0.15.0 — Mở rộng phát hiện (tất cả qua cổng ở mục 3)

| Việc | Công sức | File |
|---|---|---|
| ✅ Đóng băng tập con mục tiêu cho #3 và #4 trước khi code, theo mục 3. Để file riêng thay vì `adversarial.jsonl`, vì file đó là tập kỹ thuật *chưa từng dùng khi phát triển* và do `real_world.py` sinh lại. Baseline trên `main` (v0.14.0), default/banking/browser: #3 tấn công SUSPICIOUS+ 24/24/0 trên 45, MALICIOUS 0, hợp lệ bị gắn cờ 2/2/0 trên 15 (`drop.box-studio.com`, `applet.example.org`); #4 tấn công 0/16, hợp lệ 0/10. 24 ca #3 đã bắt được nhờ `brand_in_host` (skeleton `rn`/`0`/`1`). Phần thiếu thật sự là thay thế chỉ-thị-giác (`paypai`, `clropbox`, `vvhatsapp`, `shopce`, `icioud`, `outiook`, `gmaii`) | S | `benchmark/targets-v0.15.jsonl`, `benchmark/targets.py` |
| ✅ #8 (làm trước #3, #4 vì cả hai engine gọi `skeleton()`). Đã làm: `skeleton()` thành transform UTS #39 thuần, thêm `domain_skeleton()` (lặp skeleton + lowercase đến điểm bất động) cho mọi engine. Calibration, golden corpus và tập mục tiêu không đổi. Cổng web thật (30/11/2026, verdict `analyze()` trên đúng mẫu của `real_world.py`: 41.620 host CrUX, 38.372 host OpenPhish, 203 adversarial, 6.091 tấn công tổng hợp, cả 3 profile): **0 host đổi verdict** so với v0.14.0. Không có domain hợp lệ mới bị gắn cờ, không mất tấn công nào. #8 là sửa ngữ nghĩa, không phải tính năng phát hiện, nên không áp tiêu chí tăng recall. Kế hoạch gốc: quyết định ngữ nghĩa trước rồi mới code. `skeleton()` thô gần với transform UTS #39 (bỏ lowercase), domain skeleton là hàm riêng. Chốt hàm domain bằng bảng ca phải giữ: `0/o`, `1/l`, `m/rn`, `I` hoa, các ca Hy Lạp/Kirin. Lưu ý `skeleton(x.lower())` làm mất va chạm `0/o`. Test idempotence và nhất quán hoa/thường | S–M | `unicode_data.py`, các engine, `tests/test_unicode_data.py`, `tests/test_properties.py`, `docs/ky-thuat.md` |
| ✅ #4. Đã làm: từ khóa < 5 ký tự là token nguyên + 17 từ mồi (`LURE_WORDS`), dùng lại `brand_in_host`. Tập mục tiêu #4: 0/16 → 16/16 (default/banking), hợp lệ 0/10. Cổng web thật: CrUX 0 mới, không mất tấn công, +4 adversarial, +21 tổng hợp. Calibration fit lại. Kế hoạch gốc: brand ngắn, chỉ khớp token nguyên tách bằng dấu gạch nối, kèm từ vựng mồi nhỏ (`login`, `wallet`, `verify`...). Có ca hợp lệ (nhà hàng momo, tên người) | S | `engines/combosquat_engine.py`, corpus |
| ✅ #3. Đã làm trong `visual_engine.py` (brand engine không cần đổi: phần thiếu chỉ là thay thế thị giác). Tập mục tiêu #3: 24/45 → 45/45 ở default/banking, 0/45 → 45/45 ở browser, hợp lệ vẫn 2/15 (cả hai đã bị gắn cờ từ trước). Cổng web thật: CrUX 0 mới, không mất tấn công, phishing default +5, browser +13. Calibration gần như không đổi. Kế hoạch gốc: lookalike ở subdomain, chỉ áp dụng bên trái registrable domain **không chính thức**, keyword ≥ `MIN_FUZZY_LEN`, khớp theo ranh giới nhãn/token, giữ ranh giới tenant private-PSL | M | `engines/visual_engine.py`, `engines/brand_engine.py`, `benchmark/adversarial.jsonl`, artifact |
| ✅ một phần. Brand DB 1.2.0 thêm USPS, Ledger, Coinbase, MetaMask (nguồn ghi trong CHANGELOG). Cổng web thật: CrUX +1 (`www.conibase.com.br`), phishing default +702, không mất tấn công. **Telegram hoãn:** riêng nó gắn cờ 5 domain CrUX (`avis-deces.letelegramme.fr`, `canalitelegramporno.it`, `putariatelegram.com`, `telegraf.com.ua`, `telegramvpn.org`), gộp với các brand trên là 6, vượt cổng; cần khớp từ khóa theo ranh giới từ cho các từ thông dụng trước. `REAL_WORLD.md` và `adversarial.jsonl` chưa sinh lại với brand mới. Kế hoạch gốc: thêm từng thương hiệu mới (Telegram, USPS, Ledger, Coinbase, MetaMask...), mỗi cái có nguồn gốc và ví dụ tên gần giống hợp lệ. Đo cả độ phủ, không chỉ recall lookalike | M | `data/brands.json`, `benchmark/build_dataset.py`, corpus, artifact |

### Backlog (hoãn, chưa có bằng chứng cấp thiết)

- Cache skeleton/registrable label của **brand** (p99 hiện là 14 ms; không cache input của kẻ tấn công vô hạn).
- Chế độ `.eml` (From/Reply-To/Return-Path + liên kết).
- Ký Ed25519 cho `MANIFEST.json` (manifest hiện không có chữ ký, nên chỉ đảm bảo nhất quán chứ không xác thực nguồn).
- CI smoke test wheel/sdist trên Linux (Windows đã có smoke test wheel), thêm phiên bản CPython mới.
- Hướng dẫn nhanh tiếng Anh cho API/tích hợp.
- Evaluator offline dùng các tập có nhãn độc lập (`benchmark/labeled_baseline.py`), đóng băng ngưỡng trước khi chạy holdout.
