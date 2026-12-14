# Kết quả benchmark

Sinh tự động bởi `benchmark/calibrate.py` ngày 2026-12-14. Bộ dữ liệu: `benchmark/dataset.jsonl` (26271 dòng, 16206 tấn công), tạo bởi `benchmark/build_dataset.py`.
Train 18754 / test 7517 dòng, tách theo domain gốc. **Mọi con số đều đo trên tập test.**

## Mô hình hợp nhất (fusion)

| engine | trọng số |
|---|---|
| unicode | 13.6198 |
| idna | 0.0 |
| brand | 11.6215 |
| combosquat | 6.9703 |
| visual | 7.5569 |
| *bias* | -1.6296 |

## Mô hình đã hiệu chỉnh so với luật mức độ nghiêm trọng

| | precision | recall | F1 | tỷ lệ báo nhầm |
|---|---|---|---|---|
| đã hiệu chỉnh, p >= 0.5 (SUSPICIOUS trở lên) | 0.9864 | 0.7273 | 0.8372 | 0.014 |
| đã hiệu chỉnh, p >= 0.9 (MALICIOUS) | 0.9986 | 0.4878 | 0.6554 | 0.001 |
| luật mức độ, không hiệu chỉnh: SUSPICIOUS trở lên | 0.9854 | 0.662 | 0.792 | 0.0137 |
| luật mức độ, không hiệu chỉnh: MALICIOUS | 1.0 | 0.065 | 0.1221 | 0.0 |

ROC-AUC **0.86** (brands with typo matching: 0.9573), Brier score 0.1078, sai số hiệu chỉnh kỳ vọng (ECE) 0.0179.

## Quy tắc visual-only

Độ giống hình ảnh (`rn`/`m`, `0`/`o`, `5`/`s`, `vv`/`w`, bỏ dấu) phụ thuộc font và cách hiển thị, nên chỉ hỗ trợ chấm điểm: MALICIOUS cần thêm ít nhất một bằng chứng độc lập (Unicode, chính tả, tên thương hiệu, IDNA). Bảng so sánh mức MALICIOUS trên tập test khi không và có quy tắc.

| profile | recall MALICIOUS (không / có quy tắc) | FPR MALICIOUS (không / có) | tấn công bị hạ xuống SUSPICIOUS |
|---|---|---|---|
| default | 55,10% / 48,78% | 0,10% / 0,10% | 277 |
| banking | 72,77% / 59,84% | 1,40% / 1,37% | 567 |
| browser | 15,92% / 12,34% | 0,06% / 0,06% | 157 |

Các tấn công bị hạ (profile default) vẫn được gắn cờ SUSPICIOUS; theo loại: brand/homoglyph 269, brand/replacement 7, curated/combosquat 1.

## Hồ sơ rủi ro (risk profiles)

Ngưỡng chọn trên tập train theo mục tiêu tỷ lệ báo nhầm, đo lại trên tập test. Báo nhầm / 10k = số cảnh báo sai trên 10.000 domain hợp lệ, không phụ thuộc tỷ lệ tấn công của môi trường.

| profile | ngưỡng SUSPICIOUS | recall | báo nhầm / 10k | ngưỡng MALICIOUS | recall | báo nhầm / 10k |
|---|---|---|---|---|---|---|
| default | 0.5000 | 0.7273 | 140.0 | 0.9000 | 0.4878 | 10.0 |
| banking | 0.3172 | 0.7277 | 140.0 | 0.3172 | 0.5984 | 137.0 |
| browser | 0.8687 | 0.5521 | 10.0 | 0.9850 | 0.1234 | 6.0 |

## Các điểm vận hành

Muốn tự đặt ngân sách báo nhầm: chọn một dòng (`--max-fpr`). Các mục tiêu cho cùng ngưỡng được gộp.

| mục tiêu FPR tối đa (train) | ngưỡng | recall (test) | FPR (test) | báo nhầm / 10k (test) |
|---|---|---|---|---|
| 0.0002 | 0.9850 | 0.1592 | 0.0006 | 6.0 |
| 0.001 | 0.8687 | 0.5521 | 0.001 | 10.0 |
| 0.02 | 0.3172 | 0.7277 | 0.014 | 140.0 |

## Golden corpus (10 nhóm test bắt buộc)

153 ca gán nhãn thủ công trong `tests/golden/corpus.jsonl`, profile `default` (gắn cờ = SUSPICIOUS trở lên). Recall / FNR tính trên ca tấn công, FPR trên ca hợp lệ. Cột *xem lại (P1)* đếm các ca có nhãn được gắn cờ chỉ vì đích không chấm được (URL bị browser từ chối, đầu vào rỗng hoặc quá dài), không phải vì có bằng chứng giả mạo; các ca này nằm trong recall và FPR như báo cáo thật.

| nhóm | recall | FNR | FPR | xem lại (P1) | lỗi đã biết |
|---|---|---|---|---|---|
| ascii_lookalike | 100.0% (20/20) | 0.0% (0/20) | – |  |  |
| cyrillic_greek_homoglyph | 100.0% (14/14) | 0.0% (0/14) | – |  |  |
| mixed_script | 100.0% (5/5) | 0.0% (0/5) | 0.0% (0/3) |  |  |
| punycode_malformed | – | – | – |  |  |
| zero_width | 100.0% (9/9) | 0.0% (0/9) | – |  |  |
| bidi_override | 100.0% (7/7) | 0.0% (0/7) | – |  |  |
| vietnamese | – | – | 0.0% (0/15) |  |  |
| multilingual_legit | – | – | 0.0% (0/27) |  |  |
| multi_level_suffix | 100.0% (9/9) | 0.0% (0/9) | 0.0% (0/8) |  |  |
| url_edge | 100.0% (11/11) | 0.0% (0/11) | 0.0% (0/10) |  |  |

## Mục tiêu kỹ thuật: recall cao, báo nhầm thấp trên domain đa ngôn ngữ

| profile | recall: golden tấn công | recall: benchmark test | FPR: golden đa ngôn ngữ | FPR: mẫu âm khó (test) | FPR: top 10k (test) |
|---|---|---|---|---|---|
| default | 100.0% (75/75) | 72.7% (3189/4385) | 0.0% (0/45) | 13.6% (3/22) | 1.3% (41/3110) |
| banking | 100.0% (75/75) | 72.8% (3191/4385) | 0.0% (0/45) | 13.6% (3/22) | 1.3% (41/3110) |
| browser | 90.7% (68/75) | 55.2% (2421/4385) | 0.0% (0/45) | 9.1% (2/22) | 0.0% (1/3110) |

## Độ trễ phát hiện

Đo trên 26271 domain của benchmark, Python 3.13.7 (AMD64), một luồng, gồm cả 5 engine; số liệu thay đổi theo máy.

| p50 | p95 | p99 | lớn nhất | trung bình | thông lượng | lần gọi đầu (nạp dữ liệu) |
|---|---|---|---|---|---|---|
| 1.70 ms | 2.85 ms | 3.88 ms | 24.70 ms | 1.80 ms | 555 domain/giây | 94 ms |

## Độ tin cậy của xác suất (reliability)

Xác suất dự đoán so với tỷ lệ tấn công thật trong từng khoảng.

| khoảng dự đoán | số dòng | dự đoán trung bình | tỷ lệ tấn công thực tế |
|---|---|---|---|
| 0.1-0.2 | 4281 | 0.164 | 0.170 |
| 0.2-0.3 | 1 | 0.294 | 1.000 |
| 0.4-0.5 | 2 | 0.470 | 1.000 |
| 0.6-0.7 | 278 | 0.602 | 1.000 |
| 0.8-0.9 | 536 | 0.864 | 0.865 |
| 0.9-1.0 | 2419 | 0.987 | 0.998 |

## Phát hiện theo loại

Tỷ lệ bị gắn cờ SUSPICIOUS trở lên (p >= 0.5). Với tấn công đây là recall; với mẫu hợp lệ đây là tỷ lệ báo nhầm.

| loại | nhãn | số dòng | bị gắn cờ |
|---|---|---|---|
| brand/addition | tấn công | 550 | 72.7% |
| brand/bitsquatting | tấn công | 517 | 74.1% |
| brand/cyrillic | tấn công | 5 | 80.0% |
| brand/dictionary | tấn công | 550 | 71.3% |
| brand/homoglyph | tấn công | 535 | 79.8% |
| brand/hyphenation | tấn công | 136 | 78.7% |
| brand/insertion | tấn công | 550 | 72.7% |
| brand/omission | tấn công | 151 | 77.5% |
| brand/plural | tấn công | 37 | 67.6% |
| brand/repetition | tấn công | 81 | 75.3% |
| brand/replacement | tấn công | 526 | 73.8% |
| brand/subdomain | tấn công | 113 | 75.2% |
| brand/transposition | tấn công | 127 | 78.0% |
| brand/various | tấn công | 38 | 60.5% |
| brand/vowel-swap | tấn công | 127 | 79.5% |
| curated/combosquat | tấn công | 2 | 100.0% |
| curated/hidden-overlay | tấn công | 1 | 100.0% |
| curated/hosting | tấn công | 1 | 100.0% |
| curated/invisible | tấn công | 1 | 100.0% |
| curated/whole-script | tấn công | 1 | 100.0% |
| hard-negative | hợp lệ | 22 | 13.6% |
| top10k | hợp lệ | 3110 | 1.3% |
| unprotected/cyrillic | tấn công | 1 | 0.0% |
| unprotected/homoglyph | tấn công | 335 | 51.0% |

## Các lỗi khó nhất

Báo nhầm (hợp lệ nhưng bị gắn cờ):

- `hicloud.com` p=1.00 (top10k)
- `youtuber.net` p=1.00 (hard-negative)
- `shoplee.com` p=0.98 (hard-negative)
- `google-analytics.com` p=0.86 (top10k)
- `facebook.net` p=0.86 (top10k)
- `google.com.tr` p=0.86 (top10k)
- `images-amazon.com` p=0.86 (top10k)
- `ssl-images-amazon.com` p=0.86 (top10k)
- `google.ca` p=0.86 (top10k)
- `amazon.co.uk` p=0.86 (top10k)
- `amazon.in` p=0.86 (top10k)
- `amazon.it` p=0.86 (top10k)
- `amazon.cn` p=0.86 (top10k)
- `amazon.com.au` p=0.86 (top10k)
- `amazon.com.mx` p=0.86 (top10k)

Bỏ lọt (tấn công nhưng không bị gắn cờ):

- `airdrb.mx` p=0.16 (brand/homoglyph)
- `xn--airblb-zwa.mx` p=0.16 (brand/homoglyph)
- `xn--irlbnb-hta.mx` p=0.16 (brand/homoglyph)
- `xn--ailbnb-qib.mx` p=0.16 (brand/homoglyph)
- `anazor.co.jp` p=0.16 (brand/homoglyph)
- `annazor.co.jp` p=0.16 (brand/homoglyph)
- `anazom.co.jp` p=0.16 (brand/homoglyph)
- `amazeson.co.jp` p=0.16 (brand/plural)
- `amazeson.com` p=0.16 (brand/plural)
- `bookingp.com` p=0.16 (brand/addition)
- `bookingc.com` p=0.16 (brand/addition)
- `bookingz.com` p=0.16 (brand/addition)
- `bookingt.com` p=0.16 (brand/addition)
- `bookingf.com` p=0.16 (brand/addition)
- `booking5.com` p=0.16 (brand/addition)

## Lưu ý

- Xác suất được hiệu chỉnh theo tỷ lệ của bộ dữ liệu này (khoảng 1 tấn công trên 2 mẫu hợp lệ). Lưu lượng thật có ít tấn công hơn nhiều: hãy dùng điểm như thứ hạng và ngưỡng như mốc để xem xét.
- Tấn công lấy từ dnstwist và một danh sách tuyển chọn nhỏ; mẫu hợp lệ lấy từ OpenDNS top 10.000, bản thân danh sách này có thể lẫn vài domain giả mạo.
- Lỗi gõ ASCII của thương hiệu không có trong `brands.json` nằm ngoài phạm vi (không có gì để so sánh).
