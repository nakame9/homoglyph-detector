# Đánh giá thực tế

Sinh tự động bởi `benchmark/real_world.py`. Dữ liệu thô không nằm trong repo (điều khoản OpenPhish: chỉ dùng phi thương mại); script tải lại từ đúng commit đã ghim:

- phishing: OpenPhish Community Feed, lịch sử git `https://github.com/openphish/public_feed` tại `cd3df159544e`
- hợp lệ: Chrome UX Report top 1 triệu origin, `zakird/crux-top-lists` tại `35ba243941de`
- Brand DB 1.4.0 (`87498fc901c2`)

271.231 host phishing khác nhau, xuất hiện từ 2024-10-12 đến 2026-11-03; 998.337 host hợp lệ.

## 1. Phishing thật: phạm vi và tỷ lệ phát hiện

**Phạm vi** (quy tắc minh bạch, không dùng engine): host có chứa từ khóa của một thương hiệu được bảo vệ sau khi bỏ dấu chấm / gạch, hoặc host dùng IDN (`xn--` / Unicode).

| | số host | tỷ lệ |
|---|---|---|
| toàn bộ phishing | 271.231 | 100% |
| trong phạm vi: nhắc thương hiệu được bảo vệ | 43.035 | 15,9% |
| trong phạm vi: IDN | 166 | 0,1% |
| ngoài phạm vi | 228.030 | 84,1% |

Tỷ lệ gắn cờ (SUSPICIOUS trở lên) theo profile:

| tập | default | banking | browser |
|---|---|---|---|
| toàn bộ (mẫu ngẫu nhiên) | 11,0% (3.292/30.000) | 11,0% (3.292/30.000) | 0,5% (148/30.000) |
| trong phạm vi: thương hiệu | 68,2% (29.370/43.035) | 68,2% (29.370/43.035) | 0,5% (207/43.035) |
| trong phạm vi: IDN | 18,1% (30/166) | 18,1% (30/166) | 10,8% (18/166) |
| ngoài phạm vi (mẫu ngẫu nhiên) | 0,5% (125/25.240) | 0,5% (125/25.240) | 0,5% (117/25.240) |

**Đọc đúng con số "trong phạm vi: thương hiệu":** quy tắc phạm vi (host chứa từ khóa) gần trùng với logic của engine combosquat, nên recall ở profile default/banking gần như **tự chứng minh**, và quy tắc còn bắt nhầm chuỗi con (`gonzalo` chứa `zalo`). Con số có thông tin là cột `browser`, profile bỏ qua combosquat đứng một mình: nó cho biết bao nhiêu phishing thật nhắc thương hiệu là **giả mạo trông giống** (homoglyph, typo, hình ảnh) thay vì chỉ ghép tên thương hiệu.

Engine đóng góp nhiều nhất cho các phát hiện trong phạm vi: combosquat 29.172, brand 198, visual 22, unicode 8.

Số host bỏ lọt trong phạm vi thương hiệu ở profile default: 13.665.

## 2. Báo nhầm trên domain hợp lệ quốc tế và đa ngôn ngữ

41.620 host hợp lệ: mẫu ngẫu nhiên 40.000 từ CrUX top 1 triệu (phân bố thật theo quốc gia) cộng toàn bộ 1.678 IDN trong đó.

| nhóm | số host | FPR default | FPR banking | FPR browser |
|---|---|---|---|---|
| gTLD / khác | 25.897 | 0,3% | 0,3% | 0,0% |
| Châu Âu | 6.060 | 0,2% | 0,2% | 0,0% |
| Nam Á, Trung Đông, ĐNÁ khác | 3.011 | 0,4% | 0,4% | 0,0% |
| Mỹ Latinh | 2.744 | 0,2% | 0,2% | 0,0% |
| Đông Á | 1.907 | 0,3% | 0,3% | 0,0% |
| IDN (mọi đuôi) | 1.678 | 0,1% | 0,1% | 0,0% |
| Nga, Đông Âu (Cyrillic) | 1.277 | 0,3% | 0,3% | 0,0% |
| IDN TLD | 516 | 0,0% | 0,0% | 0,0% |
| Việt Nam | 208 | 0,0% | 0,0% | 0,0% |

**Quy tắc visual-only trên web thật**: số domain hợp lệ bị kết luận MALICIOUS khi không và có quy tắc (MALICIOUS cần bằng chứng ngoài độ giống hình ảnh), và số phishing thật trong phạm vi vẫn đạt MALICIOUS:

| profile | hợp lệ MALICIOUS: không quy tắc | có quy tắc | phishing trong phạm vi MALICIOUS: không | có |
|---|---|---|---|---|
| default | 0,0% (3/41.620) | 0,0% (3/41.620) | 0,5% (225/43.201) | 0,5% (215/43.201) |
| banking | 0,3% (120/41.620) | 0,3% (117/41.620) | 68,1% (29.400/43.201) | 68,0% (29.376/43.201) |
| browser | 0,0% (1/41.620) | 0,0% (1/41.620) | 0,5% (209/43.201) | 0,5% (200/43.201) |

- domain hợp lệ không còn bị MALICIOUS nhờ quy tắc, profile `default`: không có.
- domain hợp lệ không còn bị MALICIOUS nhờ quy tắc, profile `banking`: `mono-stil.ru`, `order.nomo.co.jp`, `www.goog1e3241.com`.
- domain hợp lệ không còn bị MALICIOUS nhờ quy tắc, profile `browser`: không có.


Engine gây báo nhầm (profile default): combosquat 115, brand 3, visual 2.

Báo nhầm còn lại ở profile browser: `connectivitycheck.platform.hicloud.com`, `www.conibase.com.br`, `dnp.eoffice.go.th`.

## 3. Kiểm định theo thời gian (temporal validation)

Train: phishing xuất hiện trước 2026-05-01; test: phishing xuất hiện từ ngày đó (7.120 host trong mẫu ngẫu nhiên, 8.742 host trong phạm vi); domain hợp lệ tách 70/30 cố định. So với cách tách ngẫu nhiên (trộn quá khứ và tương lai) để thấy mức lạc quan do rò rỉ thời gian. Recall ở FPR 1% / 0,1% với ngưỡng chọn trên chính tập test.

| mô hình | đánh giá trên | ROC-AUC | recall @ FPR 1% | recall @ FPR 0,1% | Brier | ECE |
|---|---|---|---|---|---|---|
| production (benchmark tổng hợp) | toàn bộ | 0,552 | 10,8% | 0,4% | 0,2454 | 0,1696 |
| production (benchmark tổng hợp) | trong phạm vi | 0,899 | 80,2% | 0,5% | 0,0801 | 0,0709 |
| fit trên quá khứ thật | toàn bộ | 0,553 | 11,0% | 0,2% | 0,2468 | 0,1732 |
| fit trên quá khứ thật | trong phạm vi | 0,900 | 80,4% | 1,0% | 0,1768 | 0,2641 |
| fit tách ngẫu nhiên | toàn bộ | 0,553 | 10,9% | 0,3% | 0,2367 | 0,0867 |
| fit tách ngẫu nhiên | trong phạm vi | 0,839 | 68,1% | 1,2% | 0,1592 | 0,1528 |

Recall trong phạm vi theo tháng (mô hình production, profile default), để thấy trôi dạt theo thời gian:

| tháng | 24-10 | 24-11 | 24-12 | 25-01 | 25-02 | 25-03 | 25-04 | 25-05 | 25-06 | 25-07 | 25-08 | 25-09 | 25-10 | 25-11 | 25-12 | 26-01 | 26-02 | 26-03 | 26-04 | 26-05 | 26-06 | 26-07 | 26-08 | 26-09 | 26-10 | 26-11 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| recall | 62 | 50 | 27 | 54 | 79 | 75 | 73 | 80 | 79 | 72 | 81 | 73 | 61 | 31 | 74 | 81 | 82 | 84 | 71 | 59 | 84 | 89 | 89 | 86 | 76 | 82 |
| số host | 1797 | 1959 | 2760 | 3134 | 3375 | 2619 | 1937 | 2086 | 1029 | 1042 | 1168 | 2191 | 2193 | 1937 | 936 | 1113 | 1217 | 1105 | 861 | 1729 | 1035 | 1690 | 1764 | 1415 | 1070 | 39 |

## 4. Kiểm thử adversarial

### Bỏ một kỹ thuật khi fit (leave-one-technique-out)

Fit lại tầng hợp nhất không có một loại tấn công của benchmark tổng hợp, rồi đo recall trên chính loại đó (ngưỡng default 0,5). Chênh lệch nhỏ nghĩa là kết quả không phụ thuộc vào việc đã thấy kỹ thuật đó khi fit.

| kỹ thuật bị giữ lại | recall khi đã thấy | recall khi chưa thấy |
|---|---|---|
| brand/addition | 74,7% | 74,7% |
| brand/bitsquatting | 76,9% | 76,9% |
| brand/cyrillic | 65,0% | 65,0% |
| brand/dictionary | 79,8% | 79,8% |
| brand/homoglyph | 81,3% | 55,6% |
| brand/hyphenation | 81,4% | 81,4% |
| brand/insertion | 74,6% | 74,6% |
| brand/omission | 79,7% | 79,7% |
| brand/plural | 78,9% | 78,9% |
| brand/repetition | 77,9% | 77,9% |
| brand/replacement | 75,8% | 75,8% |
| brand/subdomain | 81,5% | 81,5% |
| brand/transposition | 80,6% | 80,6% |
| brand/various | 70,7% | 70,7% |
| brand/vowel-swap | 78,8% | 78,8% |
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
| unprotected/homoglyph | 49,3% | 49,3% |

### Tập kiểm thử adversarial cố định

203 mẫu từ `benchmark/adversarial.jsonl`, chia theo kỹ thuật.

| kỹ thuật | mô tả | số mẫu | default | banking | browser |
|---|---|---|---|---|---|
| `latin_ext_homoglyph` | chữ Latin mở rộng / IPA trông giống (ɑ, ı, ɡ, ᴏ) | 19 | 100,0% | 100,0% | 100,0% |
| `uppercase_cyrillic` | viết hoa, một chữ Cyrillic hoa | 19 | 100,0% | 100,0% | 100,0% |
| `math_alphanumeric` | chữ toán học 𝐩𝐚𝐲𝐩𝐚𝐥 (IDNA ánh xạ về ASCII) | 19 | 100,0% | 100,0% | 100,0% |
| `heavy_leet` | thay nhiều chữ bằng số, kể cả cặp không có trong bảng (3→e, 4→a, 7→t) | 19 | 78,9% | 78,9% | 78,9% |
| `leet_plus_tld_swap` | thay chữ bằng số + đổi đuôi | 19 | 100,0% | 100,0% | 100,0% |
| `platform_subdomain` | tên thương hiệu trên nền tảng hosting (kiểu phổ biến nhất ngoài thực tế) | 19 | 100,0% | 100,0% | 0,0% |
| `brand_as_subdomain` | domain thật đặt làm subdomain của domain kẻ gian | 19 | 100,0% | 100,0% | 0,0% |
| `homoglyph_combosquat` | homoglyph Cyrillic + từ ghép | 19 | 100,0% | 100,0% | 100,0% |
| `double_letter_drop` | bỏ một chữ cái đôi / thêm chữ cái đôi | 19 | 89,5% | 89,5% | 89,5% |
| `armenian_homoglyph` | chữ Armenia trông giống (օ, ս, հ, ո) | 17 | 100,0% | 100,0% | 100,0% |
| `split_by_dot` | tách tên thương hiệu bằng dấu chấm | 15 | 100,0% | 100,0% | 0,0% |

Số mẫu bỏ lọt ở profile default: 6.

## 5. Hiệu chỉnh xác suất (calibration)

![Reliability diagram](../docs/img/reliability.svg)

| đánh giá | tỷ lệ tấn công | Brier | ECE |
|---|---|---|---|
| benchmark tổng hợp, tập test | 42,7% | 0,1078 | 0,0179 |
| phishing thật sau mốc, production | 36,2% | 0,2454 | 0,1696 |
| như trên, hiệu chỉnh base rate 0,36 | 36,2% | 0,2579 | 0,2032 |
| phishing thật, fit trên quá khứ | 36,2% | 0,2468 | 0,1732 |

Xác suất của mô hình production giả định tỷ lệ tấn công 42,7% (tập train của benchmark). Precision thật khi triển khai, với recall và FPR đo trên phishing thật sau mốc (profile default):

| tỷ lệ tấn công trong lưu lượng | precision trong phạm vi | precision toàn bộ |
|---|---|---|
| 0,1 | 96,5% | 78,6% |
| 0,01 | 71,2% | 25,0% |
| 0,001 | 19,7% | 3,2% |
| 0,0001 | 2,4% | 0,3% |

(FPR 0,3%, recall trong phạm vi 80,2%, toàn bộ 10,8%.) Dùng `--base-rate` để báo cáo xác suất theo tỷ lệ của hệ thống bạn.

