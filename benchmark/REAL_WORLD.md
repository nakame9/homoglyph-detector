# Đánh giá thực tế

Sinh tự động bởi `benchmark/real_world.py`. Dữ liệu thô không nằm trong repo (điều khoản OpenPhish: chỉ dùng phi thương mại); script tải lại từ đúng commit đã ghim:

- phishing: OpenPhish Community Feed, lịch sử git `https://github.com/openphish/public_feed` tại `cd3df159544e`
- hợp lệ: Chrome UX Report top 1 triệu origin, `zakird/crux-top-lists` tại `35ba243941de`
- Brand DB 1.2.0 (`4caa1e78ca3e`)

271.231 host phishing khác nhau, xuất hiện từ 2024-10-12 đến 2026-11-03; 998.337 host hợp lệ.

## 1. Phishing thật: phạm vi và tỷ lệ phát hiện

**Phạm vi** (quy tắc minh bạch, không dùng engine): host có chứa từ khóa của một thương hiệu được bảo vệ sau khi bỏ dấu chấm / gạch, hoặc host dùng IDN (`xn--` / Unicode).

| | số host | tỷ lệ |
|---|---|---|
| toàn bộ phishing | 271.231 | 100% |
| trong phạm vi: nhắc thương hiệu được bảo vệ | 18.382 | 6,8% |
| trong phạm vi: IDN | 166 | 0,1% |
| ngoài phạm vi | 252.683 | 93,2% |

Tỷ lệ gắn cờ (SUSPICIOUS trở lên) theo profile:

| tập | default | banking | browser |
|---|---|---|---|
| toàn bộ (mẫu ngẫu nhiên) | 5,8% (1.729/30.000) | 5,8% (1.729/30.000) | 0,2% (71/30.000) |
| trong phạm vi: thương hiệu | 84,3% (15.494/18.382) | 84,3% (15.494/18.382) | 0,6% (103/18.382) |
| trong phạm vi: IDN | 12,0% (20/166) | 12,0% (20/166) | 9,6% (16/166) |
| ngoài phạm vi (mẫu ngẫu nhiên) | 0,2% (58/27.976) | 0,2% (58/27.976) | 0,2% (54/27.976) |

**Đọc đúng con số "trong phạm vi: thương hiệu":** quy tắc phạm vi (host chứa từ khóa) gần trùng với logic của engine combosquat, nên recall ở profile default/banking gần như **tự chứng minh**, và quy tắc còn bắt nhầm chuỗi con (`gonzalo` chứa `zalo`). Con số có thông tin là cột `browser`, profile bỏ qua combosquat đứng một mình: nó cho biết bao nhiêu phishing thật nhắc thương hiệu là **giả mạo trông giống** (homoglyph, typo, hình ảnh) thay vì chỉ ghép tên thương hiệu.

Engine đóng góp nhiều nhất cho các phát hiện trong phạm vi: combosquat 15.397, brand 96, visual 13, unicode 8.

Số host bỏ lọt trong phạm vi thương hiệu ở profile default: 2.888.

## 2. Báo nhầm trên domain hợp lệ quốc tế và đa ngôn ngữ

41.620 host hợp lệ: mẫu ngẫu nhiên 40.000 từ CrUX top 1 triệu (phân bố thật theo quốc gia) cộng toàn bộ 1.678 IDN trong đó.

| nhóm | số host | FPR default | FPR banking | FPR browser |
|---|---|---|---|---|
| gTLD / khác | 25.897 | 0,3% | 0,3% | 0,0% |
| Châu Âu | 6.060 | 0,2% | 0,2% | 0,0% |
| Nam Á, Trung Đông, ĐNÁ khác | 3.011 | 0,3% | 0,3% | 0,0% |
| Mỹ Latinh | 2.744 | 0,2% | 0,2% | 0,0% |
| Đông Á | 1.907 | 0,3% | 0,3% | 0,0% |
| IDN (mọi đuôi) | 1.678 | 0,1% | 0,1% | 0,0% |
| Nga, Đông Âu (Cyrillic) | 1.277 | 0,3% | 0,3% | 0,0% |
| IDN TLD | 516 | 0,0% | 0,0% | 0,0% |
| Việt Nam | 208 | 0,0% | 0,0% | 0,0% |

**Quy tắc visual-only trên web thật**: số domain hợp lệ bị kết luận MALICIOUS khi không và có quy tắc (MALICIOUS cần bằng chứng ngoài độ giống hình ảnh), và số phishing thật trong phạm vi vẫn đạt MALICIOUS:

| profile | hợp lệ MALICIOUS: không quy tắc | có quy tắc | phishing trong phạm vi MALICIOUS: không | có |
|---|---|---|---|---|
| default | 0,0% (9/41.620) | 0,0% (9/41.620) | 0,6% (119/18.548) | 0,6% (114/18.548) |
| banking | 0,3% (121/41.620) | 0,3% (118/41.620) | 83,6% (15.514/18.548) | 83,6% (15.508/18.548) |
| browser | 0,0% (1/41.620) | 0,0% (1/41.620) | 0,6% (119/18.548) | 0,6% (114/18.548) |

- domain hợp lệ không còn bị MALICIOUS nhờ quy tắc, profile `default`: không có.
- domain hợp lệ không còn bị MALICIOUS nhờ quy tắc, profile `banking`: `mono-stil.ru`, `order.nomo.co.jp`, `www.goog1e3241.com`.
- domain hợp lệ không còn bị MALICIOUS nhờ quy tắc, profile `browser`: không có.


Engine gây báo nhầm (profile default): combosquat 110, brand 9, visual 2.

Báo nhầm còn lại ở profile browser: `connectivitycheck.platform.hicloud.com`, `akku1gk96.accounts.cloud.sap`, `sw-beta.xcloud.mn`, `hcm-eu10.hr.cloud.sap`, `www.conibase.com.br`, `adt93pwjq.accounts.cloud.sap`, `psr1.eu.fieldglass.cloud.sap`, `www.email.it`, `dnp.eoffice.go.th`.

## 3. Kiểm định theo thời gian (temporal validation)

Train: phishing xuất hiện trước 2026-05-01; test: phishing xuất hiện từ ngày đó (7.120 host trong mẫu ngẫu nhiên, 4.829 host trong phạm vi); domain hợp lệ tách 70/30 cố định. So với cách tách ngẫu nhiên (trộn quá khứ và tương lai) để thấy mức lạc quan do rò rỉ thời gian. Recall ở FPR 1% / 0,1% với ngưỡng chọn trên chính tập test.

| mô hình | đánh giá trên | ROC-AUC | recall @ FPR 1% | recall @ FPR 0,1% | Brier | ECE |
|---|---|---|---|---|---|---|
| production (benchmark tổng hợp) | toàn bộ | 0,536 | 7,5% | 0,3% | 0,2620 | 0,2003 |
| production (benchmark tổng hợp) | trong phạm vi | 0,988 | 97,9% | 0,5% | 0,0255 | 0,1315 |
| fit trên quá khứ thật | toàn bộ | 0,537 | 7,7% | 0,1% | 0,2330 | 0,1085 |
| fit trên quá khứ thật | trong phạm vi | 0,988 | 97,9% | 0,8% | 0,1530 | 0,3242 |
| fit tách ngẫu nhiên | toàn bộ | 0,528 | 6,0% | 0,1% | 0,2369 | 0,0213 |
| fit tách ngẫu nhiên | trong phạm vi | 0,916 | 83,4% | 1,2% | 0,1447 | 0,2663 |

Recall trong phạm vi theo tháng (mô hình production, profile default), để thấy trôi dạt theo thời gian:

| tháng | 24-10 | 24-11 | 24-12 | 25-01 | 25-02 | 25-03 | 25-04 | 25-05 | 25-06 | 25-07 | 25-08 | 25-09 | 25-10 | 25-11 | 25-12 | 26-01 | 26-02 | 26-03 | 26-04 | 26-05 | 26-06 | 26-07 | 26-08 | 26-09 | 26-10 | 26-11 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| recall | 73 | 52 | 22 | 72 | 98 | 93 | 96 | 96 | 97 | 95 | 96 | 99 | 99 | 97 | 98 | 98 | 99 | 97 | 97 | 95 | 97 | 99 | 99 | 98 | 97 | 96 |
| số host | 751 | 1021 | 2046 | 1375 | 1215 | 982 | 653 | 585 | 338 | 365 | 493 | 653 | 735 | 333 | 345 | 360 | 537 | 563 | 369 | 710 | 586 | 1041 | 1066 | 820 | 583 | 23 |

## 4. Kiểm thử adversarial

### Bỏ một kỹ thuật khi fit (leave-one-technique-out)

Fit lại tầng hợp nhất không có một loại tấn công của benchmark tổng hợp, rồi đo recall trên chính loại đó (ngưỡng default 0,5). Chênh lệch nhỏ nghĩa là kết quả không phụ thuộc vào việc đã thấy kỹ thuật đó khi fit.

| kỹ thuật bị giữ lại | recall khi đã thấy | recall khi chưa thấy |
|---|---|---|
| brand/addition | 84,8% | 84,8% |
| brand/bitsquatting | 89,0% | 89,0% |
| brand/cyrillic | 76,9% | 76,9% |
| brand/dictionary | 85,6% | 85,6% |
| brand/homoglyph | 93,7% | 61,8% |
| brand/hyphenation | 92,4% | 92,4% |
| brand/insertion | 85,2% | 85,2% |
| brand/omission | 91,2% | 91,2% |
| brand/plural | 87,1% | 87,1% |
| brand/repetition | 92,2% | 92,2% |
| brand/replacement | 87,2% | 87,2% |
| brand/subdomain | 92,1% | 92,1% |
| brand/transposition | 92,2% | 92,2% |
| brand/various | 76,5% | 76,5% |
| brand/vowel-swap | 90,0% | 90,0% |
| curated/bidi | 100,0% | 100,0% |
| curated/combosquat | 100,0% | 100,0% |
| curated/display-name | 100,0% | 100,0% |
| curated/fullwidth | 100,0% | 100,0% |
| curated/hidden-overlay | 100,0% | 100,0% |
| curated/hosting | 100,0% | 100,0% |
| curated/invisible | 100,0% | 100,0% |
| curated/mixed-number | 100,0% | 100,0% |
| curated/whole-script | 100,0% | 100,0% |
| unprotected/cyrillic | 0,0% | 0,0% |
| unprotected/homoglyph | 52,1% | 0,0% |

### Tập kiểm thử adversarial cố định

203 mẫu từ `benchmark/adversarial.jsonl`, chia theo kỹ thuật.

| kỹ thuật | mô tả | số mẫu | default | banking | browser |
|---|---|---|---|---|---|
| `latin_ext_homoglyph` | chữ Latin mở rộng / IPA trông giống (ɑ, ı, ɡ, ᴏ) | 19 | 100,0% | 100,0% | 100,0% |
| `uppercase_cyrillic` | viết hoa, một chữ Cyrillic hoa | 19 | 100,0% | 100,0% | 100,0% |
| `math_alphanumeric` | chữ toán học 𝐩𝐚𝐲𝐩𝐚𝐥 (IDNA ánh xạ về ASCII) | 19 | 100,0% | 100,0% | 100,0% |
| `heavy_leet` | thay nhiều chữ bằng số, kể cả cặp không có trong bảng (3→e, 4→a, 7→t) | 19 | 47,4% | 47,4% | 47,4% |
| `leet_plus_tld_swap` | thay chữ bằng số + đổi đuôi | 19 | 100,0% | 100,0% | 100,0% |
| `platform_subdomain` | tên thương hiệu trên nền tảng hosting (kiểu phổ biến nhất ngoài thực tế) | 19 | 100,0% | 100,0% | 0,0% |
| `brand_as_subdomain` | domain thật đặt làm subdomain của domain kẻ gian | 19 | 100,0% | 100,0% | 0,0% |
| `homoglyph_combosquat` | homoglyph Cyrillic + từ ghép | 19 | 100,0% | 100,0% | 100,0% |
| `double_letter_drop` | bỏ một chữ cái đôi / thêm chữ cái đôi | 19 | 89,5% | 89,5% | 89,5% |
| `armenian_homoglyph` | chữ Armenia trông giống (օ, ս, հ, ո) | 17 | 100,0% | 100,0% | 100,0% |
| `split_by_dot` | tách tên thương hiệu bằng dấu chấm | 15 | 100,0% | 100,0% | 0,0% |

Số mẫu bỏ lọt ở profile default: 12.

## 5. Hiệu chỉnh xác suất (calibration)

![Reliability diagram](../docs/img/reliability.svg)

| đánh giá | tỷ lệ tấn công | Brier | ECE |
|---|---|---|---|
| benchmark tổng hợp, tập test | 41,4% | 0,0534 | 0,0635 |
| phishing thật sau mốc, production | 36,2% | 0,2620 | 0,2003 |
| như trên, hiệu chỉnh base rate 0,36 | 36,2% | 0,2712 | 0,2222 |
| phishing thật, fit trên quá khứ | 36,2% | 0,2330 | 0,1085 |

Xác suất của mô hình production giả định tỷ lệ tấn công 40,8% (tập train của benchmark). Precision thật khi triển khai, với recall và FPR đo trên phishing thật sau mốc (profile default):

| tỷ lệ tấn công trong lưu lượng | precision trong phạm vi | precision toàn bộ |
|---|---|---|
| 0,1 | 97,1% | 71,8% |
| 0,01 | 75,1% | 18,8% |
| 0,001 | 23,0% | 2,2% |
| 0,0001 | 2,9% | 0,2% |

(FPR 0,3%, recall trong phạm vi 97,9%, toàn bộ 7,5%.) Dùng `--base-rate` để báo cáo xác suất theo tỷ lệ của hệ thống bạn.

