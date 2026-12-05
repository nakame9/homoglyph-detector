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

### Điều khoản và giới hạn tần suất (đọc ngày 05/12/2026)

Đọc từ phần `notices` trong phản hồi RDAP thật (mỗi máy chủ một request) và trang điều khoản được dẫn tới. Không máy chủ nào trả header giới hạn tần suất.

| TLD | Máy chủ | Điều khoản chính |
|---|---|---|
| `.com`, `.net` | Verisign | Cấm quy trình tự động khối lượng lớn. Không nêu con số giới hạn; Verisign có quyền hạn chế truy cập ([điều khoản](https://www.verisign.com/domain-names/registration-data-access-protocol/terms-service/index.xhtml)). |
| `.org` | Public Interest Registry | Cấm quy trình tự động khối lượng lớn. Truy vấn bị throttle theo IP, không nêu con số. |
| `.xyz` | CentralNic | Giới hạn 1.800 truy vấn / 15 phút cho mỗi dải IPv4 /24 hoặc IPv6 /48 ([hướng dẫn](https://centralnicregistry.com/policies/whois-guidance)). Thông báo trong RDAP còn ghi: chỉ dùng để xác định chủ sở hữu domain, không lưu hay sao chép dữ liệu. |
| `.top` | ZDNS (BANGNING) | Cấm quy trình tự động khối lượng lớn và tổng hợp phần lớn cơ sở dữ liệu. |
| `.dev`, `.app` | Google Registry | Chương trình thử nghiệm. Cấm quy trình tự động khối lượng lớn và tổng hợp phần lớn cơ sở dữ liệu; Google có thể lưu thông tin truy vấn. |
| 451 TLD, ví dụ `.info`, `.ai`, `.academy`, `.bet` | Identity Digital | Cấm quy trình tự động khối lượng lớn. Truy vấn bị throttle, không nêu con số. Dữ liệu chỉ dùng cho mục đích thông tin ([chính sách](https://www.identity.digital/policies/rdds-access-policy)). Không nói gì về lưu dữ liệu. |
| `.online`, `.site`, `.store`, `.tech`, `.click`, `.data`… | Tucows Registry (`rdap.radix.host`, `rdap.registry.click`, `rdap.mobile-registry.com`) | Cấm quy trình tự động khối lượng lớn; chỉ cho truy vấn từng lần. Không nói gì về lưu dữ liệu. Request thứ hai trong vài giây tới `rdap.registry.click` trả về nội dung không phải JSON. |
| 81 TLD, ví dụ `.jobs`, `.free`, `.buy`, `.office`, `.microsoft` | Nominet | **Cấm trích, sao chép hoặc dùng lại toàn bộ hay một phần dữ liệu nếu không được chủ máy chủ cho phép trước.** Cấm quy trình tự động khối lượng lớn. Trang điều khoản trả HTTP 403; nội dung trên lấy từ `notices` trong phản hồi RDAP. |
| 46 TLD, ví dụ `.shop`, `.sony`, `.honda` | GMO Registry | Trả **HTTP 429 (Too Many Requests) ngay request đầu tiên**. Chưa tìm thấy trang điều khoản RDAP. |

Cách `--rdap` tuân theo:

- Chỉ tra khi người dùng hỏi, tuần tự, mỗi domain một lần.
- Tối đa 20 lượt tra mạng mỗi lần chạy (`MAX_LOOKUPS`). Domain sau đó báo "chưa tra". Kết quả trong cache không tính vào giới hạn này.
- Không dùng để thu thập hay xuất lại dữ liệu registry. Chỉ dùng ngày đăng ký.
- Quy tắc riêng theo máy chủ (`SERVER_RULES` trong `src/homoglyph_detector/rdap.py`):

  | Máy chủ | Quy tắc | Người dùng thấy |
  |---|---|---|
  | `rdap.centralnic.com` | tra nhưng **không cache**, không dùng cache cũ | thông báo domain mới như thường |
  | `rdap.nominet.uk` | **không tra** | "chưa xác định được ngày đăng ký" |
  | còn lại, kể cả GMO | tra và cache 7 ngày; lỗi 429 tính là tra thất bại | như thường |

  Khi một registry trả lời, chỉ cần sửa một dòng trong bảng.

Bootstrap có 381 máy chủ cho 1.205 TLD. Bảng trên phủ các nhà vận hành lớn nhất; khoảng 370 máy chủ nhỏ (phần lớn 1–5 TLD, nhiều TLD thương hiệu) chưa đọc.

**Chủ dự án đã chọn hỏi thẳng CentralNic (05/12/2026); chờ trả lời.** Điều khoản của Nominet còn chặt hơn (cấm dùng lại cả một phần dữ liệu nếu không xin phép trước). Gốc vấn đề: điều khoản của CentralNic (`.xyz` và các TLD khác do CentralNic vận hành) cấm lưu dữ liệu và chỉ cho dùng để xác định chủ sở hữu domain. Cache 7 ngày và mục đích "tuổi domain" có thể không khớp. Có ba cách: bỏ cache cho máy chủ CentralNic, không tra các TLD đó, hoặc hỏi CentralNic.

### Chưa kiểm tra

- Ngưỡng 14 ngày là đề xuất trong lộ trình, chưa đo trên mẫu domain mới đăng ký.
