# Benchmark và hiệu chỉnh

> Có **hai** bộ đánh giá. Benchmark tổng hợp (phần đầu tài liệu) dùng để hiệu chỉnh và so sánh phiên bản. [Đánh giá thực tế](#đánh-giá-thực-tế) (phishing thật, web thật, theo thời gian, adversarial) mới cho biết hiệu quả khi triển khai.

Điểm số của công cụ không đặt bằng tay: trọng số của tầng hợp nhất được **học và đo trên một benchmark** gồm 26.271 tên miền có nhãn. Báo cáo đầy đủ (theo từng loại tấn công, bảng độ tin cậy, các lỗi khó nhất) ở [`benchmark/RESULTS.md`](../benchmark/RESULTS.md); file đó được sinh tự động.

## Bộ dữ liệu

`benchmark/build_dataset.py` tạo `benchmark/dataset.jsonl` từ các nguồn **độc lập với công cụ**, để tránh "tự chấm bài mình":

| Nhãn | Nguồn | Số lượng |
|---|---|---|
| hợp lệ | [OpenDNS top 10.000](https://github.com/opendns/public-domain-lists) + mẫu âm khó: trang Việt Nam, IDN hợp lệ ở cả hai dạng (Unicode và `xn--`), từ thật gần tên thương hiệu | 10.065 |
| tấn công | mọi fuzzer của [dnstwist](https://github.com/elceef/dnstwist) trên từng domain thương hiệu (kể cả combosquat với từ điển `login`, `secure`, `verify`, ...), IDN homoglyph của 150 domain phổ biến không được bảo vệ, và một danh sách tuyển chọn các trò bidi / ký tự ẩn / fullwidth | 16.206 |

- Domain gốc có tên ngắn hơn 4 ký tự (`wa.me`) không được dùng để sinh biến thể: `aa.me`, `wz.me` là tên khác chứ không phải bản giả mạo.
- Domain lưu dạng escape JSON nên file là ASCII thuần, không chứa ký tự ẩn thật.
- Mỗi dòng có `group` (domain gốc): mọi biến thể của một domain nằm cùng phía train hoặc test.

## Hiệu chỉnh

`benchmark/calibrate.py`:
1. chạy 5 engine trên mọi domain để lấy điểm thô;
2. tách 70% train / 30% test theo `group` (SHA-256 của domain gốc), nên tập test gồm toàn domain mô hình chưa thấy;
3. học logistic regression (phương pháp Newton, L2) với **trọng số ≥ 0**: thêm bằng chứng không bao giờ làm giảm rủi ro. Hai lớp được đặt trọng số để tấn công luôn chiếm 42,7% (`TRAIN_PRIOR`), nên thêm thương hiệu không làm lệch mọi xác suất;
4. chọn ngưỡng cho từng profile rủi ro trên đường cong của tập train;
5. đo trên tập test, ghi `data/calibration.json` + `benchmark/RESULTS.md`, rồi tự niêm phong `MANIFEST.json`.

Kết quả tái tạo được từng byte; CI chạy lại và báo lỗi nếu `calibration.json` không khớp code.

Trọng số (Brand DB 1.4.0): unicode 13.6198, idna 0.0, brand 11.6215, combosquat 6.9703, visual 7.5569, bias -1.6296. Ngưỡng của profile `default`: `SUSPICIOUS` khi p ≥ 0.5 (khả năng cao hơn không), `MALICIOUS` khi p ≥ 0.9 (9 trên 10). Các profile khác (`banking`, `browser`) và ngân sách báo nhầm riêng được chọn trên tập train theo mục tiêu tỷ lệ báo nhầm: xem [risk scoring](risk-scoring.md).

## Kết quả trên tập test (7.517 dòng, Brand DB 1.4.0)

| | precision | recall | F1 | tỷ lệ báo nhầm |
|---|---|---|---|---|
| đã hiệu chỉnh, p ≥ 0.5 | 0.9864 | 0.7273 | 0.8372 | 0.0140 |
| đã hiệu chỉnh, p ≥ 0.9 | 0.9986 | 0.4878 | 0.6554 | 0.0010 |
| luật mức độ, không hiệu chỉnh | 0.9854 | 0.6620 | 0.7920 | 0.0137 |

Ngoài ra: FNR (tỷ lệ bỏ lọt) = 1 − recall; kết quả theo 10 nhóm trên golden corpus, mục tiêu kỹ thuật theo profile và độ trễ phát hiện nằm trong `RESULTS.md` (xem [testing](testing.md#kết-quả-đo)).

ROC-AUC 0.86, Brier score 0.1078, sai số hiệu chỉnh kỳ vọng (ECE) 0.0179.

Recall và AUC chung thấp hơn các bản trước vì Brand DB 1.4.0 thêm nhiều thương hiệu chỉ khớp token nguyên hoặc có từ khóa ngắn (Meta, Gemini, Booking.com…), mà công cụ cố ý không khớp lỗi gõ. Trên các thương hiệu có so khớp lỗi gõ: AUC 0.9573, F1 0.9516.

## Benchmark đã phát hiện gì

Mỗi vấn đề được tìm ra khi đọc lỗi, sửa trong engine, rồi đo lại:

1. **Rò rỉ dữ liệu:** mọi tấn công đều ở dạng `xn--`, không mẫu hợp lệ nào như vậy, nên mô hình đầu tiên học sai thành "punycode = tấn công" (trọng số idna 21.8). Sửa: chuyển đổi punycode chỉ là `info`, và đưa IDN hợp lệ vào ở cả hai dạng.
2. **Lỗi code:** khoảng cách typosquat tính trên skeleton, nơi `amazon` thành `arnazon`, nên bỏ lọt `aazon.com`; lỗi hoán vị (`amaozn`) có recall **0%**. Sửa: khoảng cách optimal string alignment trên cả dạng gốc lẫn skeleton, so cả với tên domain chính thức (`office` từ `office.com`).
3. **Gộp nhầm bằng chứng:** domain thật của thương hiệu (`amazon.co.uk`, `google-analytics.com`) và combosquat lừa đảo dùng chung một điểm. Sửa: tách engine **combosquat** riêng, thêm combosquat của dnstwist vào dữ liệu để trọng số được học riêng.
4. **Bỏ lọt homoglyph có dấu:** chữ Latin có dấu (ž, ă, ľ) không là "confusable" trong UTS #39 (recall homoglyph 63%). Sửa: engine visual đọc thêm skeleton bỏ dấu, mỗi dấu tốn một chi phí nhỏ (sau sửa khoảng 90%).
5. **Đếm trùng:** một IDN tiếng Nga hợp lệ bị chấm 1.00 vì mỗi chữ Cyrillic được tính là một bằng chứng. Sửa: bằng chứng cùng loại chỉ tính một lần, chữ trông giống riêng lẻ là `info`.

## Giới hạn đã đo được

- Xác suất bám theo tỷ lệ của benchmark (khoảng 3 tấn công trên 4 mẫu hợp lệ). Domain không có bằng chứng gì vẫn nhận khoảng 16/100, tức tỷ lệ tấn công không để lại dấu vết trong benchmark. Lưu lượng thật có ít tấn công hơn nhiều: hãy dùng điểm như **thứ hạng** và ngưỡng như **mốc để xem xét**.
- Từ thật cách tên thương hiệu ngắn đúng một ký tự bị chấm cao (`apply.com`, `ymail.com`).
- Domain thật của thương hiệu nhưng chưa có trong `brands.json` bị coi là combosquat.
- Homoglyph có dấu của domain **không được bảo vệ** chỉ bắt được khoảng một nửa, vì dấu là bình thường trong tiếng Việt và các tiếng châu Âu.
- Tấn công trong benchmark là do dnstwist sinh ra. Phishing thật (OpenPhish) được đo riêng ở [Đánh giá thực tế](#đánh-giá-thực-tế). Tập holdout có nhãn cho 1.0 đã lấy mẫu (`benchmark/holdout.py`) nhưng chưa rà nhãn và chưa chấm.

## Chạy lại

```bash
pip install -e ".[bench]"
python benchmark/build_dataset.py   # cần internet: tải OpenDNS top 10k, chạy dnstwist (~30 giây)
python benchmark/calibrate.py       # ~1 phút, ghi calibration.json + RESULTS.md, tự niêm phong
pytest -q
```

## Đánh giá thực tế

Benchmark tổng hợp có giới hạn cơ bản: domain sinh bằng công cụ hoán vị (dnstwist) không đại diện cho phishing đang hoạt động. `benchmark/real_world.py` bổ sung năm hạng mục; báo cáo đầy đủ ở [`benchmark/REAL_WORLD.md`](../benchmark/REAL_WORLD.md).

| Hạng mục | Dữ liệu | Kết quả chính |
|---|---|---|
| 1. Phishing thật | 271.231 host từ lịch sử [OpenPhish Community Feed](https://github.com/openphish/public_feed), 10/2024 → 11/2026 | Brand DB 1.4.0 và profile default gắn cờ 11,0% mẫu ngẫu nhiên và 68,2% nhóm có từ khóa thương hiệu. Với 1.3.1 là 5,8% và 80,9%: nhóm có từ khóa nay rộng hơn (43.035 host so với 19.175) và nhiều từ khóa mới là từ thường |
| 2. Domain hợp lệ quốc tế | 41.620 host từ [Chrome UX Report](https://github.com/zakird/crux-top-lists), gồm 1.678 IDN | FPR làm tròn theo khu vực từ 0,0% đến 0,4% với Brand DB 1.4.0 |
| 3. Temporal validation | Fit trên phishing trước 01/05/2026, test trên phishing sau mốc | So sánh độ ổn định và calibration theo thời gian trong báo cáo đầy đủ |
| 4. Adversarial | Leave-one-technique-out trên benchmark và 203 mẫu cố định từ 11 kỹ thuật | Báo cáo ghi recall từng kỹ thuật theo profile |
| 5. Calibration | Brier, ECE, [reliability diagram](img/reliability.svg) | xem bên dưới |

**Đánh giá thực tế đã phát hiện một lỗi báo nhầm** mà benchmark tổng hợp và golden corpus đều bỏ sót: chữ Latin có dấu hoặc chữ ghép (`mæglerhuset.dk`, `borsaekranı.com`) bị coi là "cả nhãn trông như ASCII". Đã sửa: FPR trên IDN hợp lệ giảm từ 0,3% xuống 0,1%, ở profile `browser` từ 0,2% xuống 0%.

### Xác suất không phải tỷ lệ tấn công thật

Tầng hợp nhất là logistic regression fit ở tỷ lệ 42,7% tấn công. Xác suất của nó **chỉ đúng với tỷ lệ đó** và với kiểu tấn công giống benchmark. Khi triển khai có hai độ lệch khác nhau:

1. **Lệch tỷ lệ (prior shift)**: lưu lượng thật có ít tấn công hơn nhiều. Phần này sửa được bằng công thức Bayes: `--base-rate R` (CLI), `analyze(..., base_rate=R)` (thư viện), trả về `probability_at_base_rate`. Ví dụ `paypal-login.com`: 86% trên benchmark, **0,85%** khi 1/1.000 đầu vào là tấn công; `5hopee.vn`: 100% → 95%. Verdict không đổi, vì ngưỡng của profile là ngân sách tỷ lệ báo nhầm, không phụ thuộc tỷ lệ tấn công.
2. **Lệch phân bố (covariate shift)**: phishing thật phần lớn không có dấu hiệu giả mạo nào, nên ở mức dự đoán 16% thì 34% là tấn công thật trong tập đo có 36% tấn công (xem reliability diagram). Hiệu chỉnh base rate **không** sửa được độ lệch này (ECE 0,170 → 0,203). Fit lại trên phishing thật của các tháng trước cũng không giảm được (ECE 0,173 trên các tháng sau).

Precision khi triển khai, tính từ recall và FPR đo trên phishing thật sau mốc thời gian:

| tỷ lệ tấn công trong lưu lượng | precision: phạm vi của công cụ | precision: mọi phishing |
|---|---|---|
| 1 / 10 | 96,5% | 78,6% |
| 1 / 100 | 71,2% | 25,0% |
| 1 / 1.000 | 19,7% | 3,2% |
| 1 / 10.000 | 2,4% | 0,3% |

Với DNS resolver hay email gateway (tỷ lệ tấn công rất thấp), dùng profile `browser` hoặc `--max-fpr` với ngân sách nhỏ, và coi kết quả SUSPICIOUS là tín hiệu để điều tra, không phải để chặn tự động.

### Chạy lại

```bash
pip install -e ".[dev,bench]"
python benchmark/real_world.py    # lần đầu cần mạng; khoảng 2 phút trên 12 lõi khi đã tải dữ liệu
```

Benchmark dùng Brand DB đi kèm. Khóa cache điểm gồm mã nguồn, dữ liệu, Brand DB và phiên bản Python, IDNA, PSL.

Dữ liệu thô không nằm trong repo: OpenPhish Community Feed chỉ cho dùng phi thương mại ([điều khoản](https://openphish.com/terms.html)). Script tải lại từ đúng commit đã ghim, chỉ giữ hostname (không giữ URL đầy đủ, vốn có thể chứa email nạn nhân), và cache vào `benchmark/.cache/` (không commit).
