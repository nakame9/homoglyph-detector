# Ứng viên thương hiệu mới (0.17)

Mục hoãn từ 0.16: tìm thương hiệu nào chiếm phần lớn host phishing **ngoài phạm vi** (host không chứa từ khóa của 18 thương hiệu đang bảo vệ), để chọn brand mới theo dữ liệu. Chưa thêm brand nào; đây là đầu vào cho quyết định của chủ dự án.

## Dữ liệu và cách đếm

- **Nguồn:** lịch sử OpenPhish Community Feed ghim tại commit `cd3df159` (như `benchmark/real_world.py`), từ 12/10/2024 tới 03/11/2026. Có 271.231 host, trong đó 251.890 host (92,9%) nằm ngoài phạm vi theo luật `in_scope()`. Chỉ phân tích hostname. Theo điều khoản OpenPhish, file này chỉ ghi số đếm, không ghi hostname.
- **Cách đếm:** host khớp tên thương hiệu, kể cả các lỗi chính tả gặp nhiều khi rà soát (Trezor: `trezr`, `trzor`, `trezo`). Tên dễ trùng từ thường (`meta`, `dana`, `chase`, `aol`, `shaw`, `juno`) chỉ được tính khi đứng thành một token riêng. Cột "registrable" đếm mỗi registrable domain một lần; với nền tảng thuê (`*.webflow.io`, `*.pages.dev`), registrable domain chính là trang con.
- **Rà soát:** với mỗi ứng viên lớn, đọc 8 host lấy ngẫu nhiên để xác nhận đó là giả mạo thật. Kết quả ở cột "Ghi chú".

## Xếp hạng

"180 ngày" là số host xuất hiện lần đầu trong 180 ngày cuối của cửa sổ (06/05 → 03/11/2026).

| Thương hiệu | Host | Registrable | 180 ngày | Ghi chú khi rà mẫu |
|---|---|---|---|---|
| Trezor (ví crypto) | 4.373 | 4.234 | 489 | Rõ ràng giả mạo, phần lớn trên `webflow.io`. Cùng nhóm với Ledger và MetaMask đang bảo vệ. |
| Meta | 4.040 | 3.331 | 624 | Mẫu 8 host: khoảng một nửa giả mạo trang hỗ trợ / khiếu nại của Meta, còn lại chỉ tình cờ chứa token `meta`. Cần rà thêm. |
| Instagram | 1.077 | 717 | 478 | Thuộc Meta; tăng mạnh gần đây. |
| Netflix | 1.601 | 1.148 | 312 | **Lẫn nhiều** project "netflix-clone" của người học lập trình mà feed vẫn gắn nhãn phishing. |
| NDAX (sàn crypto Canada) | 1.290 | 1.277 | 42 | Giả mạo rõ, nhưng đã giảm. |
| Allegro (Ba Lan) | 705 | 686 | 114 | Giả mạo `allegrolokalnie.pl` rõ ràng. |
| KuCoin | 819 | 683 | 73 | |
| Robinhood | 701 | 680 | 54 | |
| TikTok | 742 | 669 | 73 | |
| iTrustCapital | 648 | 636 | 17 | Đã giảm. |
| Uphold | 796 | 584 | 78 | Giả mạo rõ. |
| BlockFi | 549 | 525 | 18 | Đã giảm. |
| OpenSea | 615 | 517 | 20 | |
| DANA (ví điện tử Indonesia) | 607 | 505 | 83 | Giả mạo rõ (`dana-indonesia`, `claim-dana`). |
| Gemini | 700 | 498 | 47 | **Lẫn** sàn crypto Gemini và trợ lý AI Gemini của Google. |
| Verizon | 468 | 468 | 1 | Gần như đã ngừng. |
| DHL | 406 | 370 | 81 | |
| Booking.com | 389 | 359 | 79 | |
| Roblox | 379 | 301 | 166 | Tăng gần đây. |
| Xfinity | 489 | 84 | 369 | Ít registrable domain nhưng nhiều host gần đây. |
| MoonPay | 199 | 168 | 112 | Tăng gần đây. |

Các thương hiệu khác dưới 300 registrable domain: eBay, Spotify, Steam, Exodus, Binance, imToken, SMBC Vpass, Airbnb, Chase, Kraken, Crypto.com, DocuSign, Yahoo, Adobe, Telstra.

## Nhận xét

- **Không thương hiệu nào chiếm phần lớn.** Ứng viên lớn nhất (Trezor) chỉ khoảng 1,7% số host ngoài phạm vi. Phần lớn host ngoài phạm vi là trang trên nền tảng tạo web miễn phí (Weebly, GoDaddy Sites, Glitch, Webflow) với tên chung chung như `login`, `support`, `secure`, không nhắm một thương hiệu nhận ra được từ tên. Thêm brand sẽ nâng độ phủ từng chút, không thay đổi bức tranh 93%.
- **Lỗi chính tả của brand đang bảo vệ cũng nằm ngoài phạm vi** của luật `in_scope()`, vì luật này chỉ so chuỗi con: ví dụ `ledgr`, `ledgre` (Ledger) và `whats`, `whatapp` (WhatsApp). Bộ phát hiện có thể vẫn bắt được những host này; con số "ngoài phạm vi" do đó hơi phóng đại phần thiếu.
- **Nhãn của feed có nhiễu** (bản clone Netflix, Gemini AI). Trước khi thêm brand dựa trên các con số này cần rà nhãn kỹ hơn.

## Đề xuất (chủ dự án quyết)

1. **Trezor**: lớn nhất, giả mạo rõ, cùng loại với Ledger và MetaMask.
2. **Instagram** và **Meta**: thêm vào brand `facebook` hiện có. Từ khóa `meta` cần luật riêng vì là từ thường (`metal`, `metadata`).
3. **Allegro**, **DANA**, **Uphold**, **Roblox**: giả mạo rõ, tăng hoặc giữ đều gần đây.
4. **Chưa nên thêm** chỉ dựa trên số đếm: Netflix và Gemini (nhãn lẫn nhiễu), NDAX, iTrustCapital, BlockFi và Verizon (đã giảm mạnh).

Thêm brand là thay đổi Brand DB, nên phải qua cổng chất lượng và kèm tập mục tiêu đóng băng trước khi code.

## Kết quả: Brand DB 1.4.0

Chủ dự án chọn thêm càng nhiều thương hiệu càng tốt trong giới hạn của cổng (05/12/2026). Tập mục tiêu được đóng băng trước khi sửa `brands.json` (`benchmark/brand_targets.py`, SHA-256 `ba1ba71bb48ba96a…`: 27.377 host OpenPhish chứa từ khóa mới mà không chứa từ khóa của Brand DB 1.3.1, cùng 4.468 host CrUX top 1M chứa từ khóa mới).

**Đã thêm 30 thương hiệu.** Domain chính thức lấy từ trường "official website" (P856) trên Wikidata, trừ các dòng ghi khác:

| Thương hiệu | Domain chính thức | Nguồn |
|---|---|---|
| Trezor | `trezor.io` | Wikidata Q102265616 |
| Instagram | `instagram.com` | Q209330 |
| Meta | `meta.com`, `meta.ai` | Q380, Q136002360 |
| Netflix | `netflix.com` | Q907311 |
| NDAX | `ndax.io` | chỉ có trang chủ của chính NDAX (không có mục Wikidata) |
| KuCoin | `kucoin.com` | Q97572932 |
| Robinhood | `robinhood.com` | Q18155123 |
| TikTok | `tiktok.com` | Q48938223 |
| iTrustCapital | `itrustcapital.com` | chỉ có trang chủ của chính iTrustCapital |
| Uphold | `uphold.com` | Q22073141 |
| BlockFi | `blockfi.com` | Q115245151 |
| OpenSea | `opensea.io` | Q106650129 |
| DANA | `dana.id` | Wikipedia tiếng Indonesia, bài "Dana (layanan pembayaran)" |
| Gemini | `gemini.com` | Q22908594 |
| Verizon | `verizon.com`, `verizonwireless.com`, `verizon.net` | Q467752, Q919641 |
| Booking.com | `booking.com` | Q4035313 |
| Roblox | `roblox.com` | Q692989 |
| Xfinity | `xfinity.com` | Q5151002 |
| MoonPay | `moonpay.com` | Q133814918 |
| Spotify | `spotify.com`, `spotifycdn.com` | Q689141; `spotifycdn.com` có trong [tài liệu Web API của Spotify](https://developer.spotify.com/documentation/web-api/reference/get-track) (`developer-assets.spotifycdn.com`) |
| Steam | `steampowered.com`, `steamcommunity.com` | Q337535; `steamcommunity.com` đăng thông báo chính thức của Valve, được bài Wikipedia "Steam (service)" dẫn |
| imToken | `token.im` | chỉ có trang chủ của chính imToken |
| Airbnb | `airbnb.com`, `.co.uk`, `.fr`, `.ca`, `.it`, `.es`, `.com.br`, `.jp`, `.mx` | Q63327 |
| Chase | `chase.com` | Q524629 |
| Kraken | `kraken.com` | Q22906202 |
| Crypto.com | `crypto.com` | Q105659003 |
| Docusign | `docusign.com`, `docusign.net` | Q5287613 (`docusign.com`); `docusign.net` có trong [trang Trust của Docusign](https://www.docusign.com/trust/security/esignature) |
| Yahoo | `yahoo.com`, `yahoo.co.jp` | Q37093; `yahoo.co.jp`: Yahoo! JAPAN (Wikidata Q113685306 ghi `news.yahoo.co.jp`) |
| Adobe | `adobe.com` | Q11463 |
| Telstra | `telstra.com.au`, `telstra.com` | Q721162; trang chủ `telstra.com.au` dẫn tới `careers.telstra.com`, `email.telstra.com` |

Google có thêm `gemini.google`: TLD `.google` do Charleston Road Registry Inc. vận hành ([IANA](https://www.iana.org/domains/root/db/google.html)), như `cloud.microsoft` của Microsoft.

**Không thêm** (có thể xét lại khi có nguồn hoặc cách khớp tốt hơn):
- eBay, SMBC (Vpass), DHL: từ khóa ngắn nên gần như không bắt thêm host nào, lại gắn cờ trang quốc gia của chính hãng (`ebay.ch`, `dhl.pl`, `vpass.ne.jp`).
- Binance, Allegro, Exodus: gắn cờ `binance.bh`, `binance.th`, `help.allegro.com`, `exodus.com.pl` trên CrUX, và không tìm được nguồn xác nhận chủ của các domain đó.
- Netflix và Gemini được thêm dù nhãn của feed có nhiễu: nhiễu làm sai số đếm, không làm sai việc bảo vệ.

**Cổng** (so với `main` `21769e4`, tập host `36a92778…`):

| Tập | Profile | Trước | Sau |
|---|---|---|---|
| OpenPhish (47.232 host) | default, SUSPICIOUS+ | 15.581 | 17.152 |
| OpenPhish | browser, SUSPICIOUS+ | 173 | 252 |
| Tập mục tiêu (27.377 host) | default, SUSPICIOUS+ | 31 | 14.029 |
| Tập mục tiêu | browser, SUSPICIOUS+ | 20 | 265 |
| CrUX (41.620 host) | default, domain mới bị gắn cờ | | 5 |
| CrUX | browser, domain mới bị gắn cờ | | 0 |

Năm domain CrUX mới bị gắn cờ ở `default`: `elite-instagram.apkpure.co.in`, `gta-san-andreas-netflix.en.download.it`, `spotify.en.filerox.com`, `www.airbnb.co.nz`, `yahoo.mydashboard.oath.com`. Ngoại lệ đã được chủ dự án chấp nhận (9 tấn công tổng hợp sát ngưỡng, ROC-AUC đo trên thương hiệu có so khớp lỗi gõ) ghi ở mục 3 của `KE-HOACH-PHAT-TRIEN.md`.

Trên toàn bộ 4.468 host CrUX chứa từ khóa mới (không chỉ mẫu của cổng), `default` gắn cờ 259 host, phần lớn là trang tải app, fan wiki và subdomain mang tên thương hiệu trên dịch vụ khác. `browser` chặn (MALICIOUS) 2 host: `spotifyy.ir` và `www.openseas.gr`.

**Giới hạn đã biết:** domain hạ tầng của chính hãng nhưng chưa tìm được nguồn vẫn ra SUSPICIOUS ở `default` (không ở `browser`): `cdninstagram.com` (ảnh Instagram), `yahooapis.com`, `netflix.net`, `imtoken.com`, và `steamcommunity-a.akamaihd.net` (hạ tầng dùng chung của Akamai, không thể đưa vào danh sách chính thức). Đây là cùng loại với lỗi có sẵn của các brand cũ (`lh3.googleusercontent.com`, `www.paypalobjects.com`, `m.media-amazon.com` cũng ra SUSPICIOUS trên `main`). Thêm domain khi có nguồn.
