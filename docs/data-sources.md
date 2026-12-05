# Nguồn dữ liệu và quyền riêng tư

Mọi phần phát hiện chạy offline với dữ liệu đóng gói trong `src/homoglyph_detector/data/`, mỗi file được ghim SHA-256 trong `MANIFEST.json` (`homoglyph-detector --verify`). Công cụ chỉ dùng mạng khi người dùng bật `--rdap`.

## Dữ liệu đóng gói

| File | Nguồn | Giấy phép | Cập nhật |
|---|---|---|---|
| `confusables.txt`, `IdentifierStatus.txt`, `Scripts.txt`, `ScriptExtensions.txt`, `ScriptAliases.txt`, `BidiControl.txt`, `DefaultIgnorable.txt` | Unicode, Inc. (UTS #39, UCD) | [Unicode License v3](https://www.unicode.org/license.txt) | theo phiên bản Unicode |
| `brands.json` | biên soạn thủ công, xem [brand-database.md](brand-database.md) | MIT (như mã nguồn) | khi thêm thương hiệu |
| `calibration.json` | `benchmark/calibrate.py` trên `benchmark/dataset.jsonl` | MIT | khi đổi cách chấm điểm |
| `popular-domains.list` | registrable domain của 10.000 origin đầu trong [Chrome UX Report](https://developer.chrome.com/docs/crux), bản ghim trong [zakird/crux-top-lists](https://github.com/zakird/crux-top-lists) | CC BY 4.0, ghi công Google ([điều khoản](https://developer.chrome.com/docs/crux/methodology#license)) | `scripts/build_popular.py` |
| `rdap-dns.json` | [IANA RDAP bootstrap cho DNS](https://data.iana.org/rdap/dns.json), bản `publication` ghi trong file | dữ liệu công khai của IANA | chép lại bản mới khi phát hành |

## `--rdap`: tra ngày đăng ký (nửa online)

1. Năm engine chấm đầu vào offline như mọi khi. Verdict và mã thoát không phụ thuộc kết quả tra.
2. Không tra nếu đích là:
   - địa chỉ IP, tên không có dấu chấm hoặc tên hiển thị;
   - domain có trong `popular-domains.list`;
   - trang con trên nền tảng thuê (phần private của Public Suffix List, ví dụ `*.github.io`, `*.pages.dev`), vì tuổi của nền tảng không nói gì về trang con;
   - TLD không có máy chủ RDAP trong bootstrap (ví dụ `.vn`, `.io` ở bản `2026-12-02`).
3. Còn lại, công cụ gửi một request HTTPS `GET <máy chủ RDAP của TLD>/domain/<registrable domain>` và đọc sự kiện `registration`. Domain đăng ký chưa tới 14 ngày được thông báo riêng (`NEW DOMAIN`). Thông báo này không chặn và không phải bằng chứng lừa đảo.
4. Khi không tra được (mất mạng, hết thời gian chờ 5 giây, registry lỗi hoặc không có domain), công cụ chỉ báo "chưa xác định được ngày đăng ký", không khẳng định tuổi domain.

### Dữ liệu gửi đi

- **Chỉ gửi registrable domain**, ví dụ `evil-shop.com` khi đầu vào là `https://user:pass@login.evil-shop.com/reset?token=...`.
- Không gửi subdomain, đường dẫn, query, userinfo, phần trước `@` của email, tên hiển thị hay định danh người dùng.
- Header chỉ có `Accept: application/rdap+json` và `User-Agent: homoglyph-detector/<phiên bản>`.
- Registry nhận được địa chỉ IP của máy tra và domain được tra, theo chính sách của từng registry.

### Cache

Kết quả tra được (có ngày đăng ký) lưu 7 ngày trong `rdap.json`, trong thư mục `homoglyph-detector` dưới `HOMOGLYPH_CACHE_DIR`, `%LOCALAPPDATA%`, `$XDG_CACHE_HOME` hoặc `~/.cache`. Tra thất bại thì không lưu. Xóa file này là xóa lịch sử tra.

### Chưa kiểm tra

- Giới hạn tần suất và điều khoản sử dụng của từng máy chủ RDAP (ví dụ `rdap.verisign.com` cho `.com`, `.net`) chưa đo, chưa đọc. CLI tra tuần tự, mỗi domain một lần trong một lượt chạy.
- Ngưỡng 14 ngày là đề xuất trong lộ trình, chưa đo trên mẫu domain mới đăng ký.
