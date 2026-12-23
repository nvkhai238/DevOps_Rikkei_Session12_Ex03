# Bài tập 3: Cấu hình Header Security

Tình huống: đội Security scan hệ thống và yêu cầu Nginx trả về các HTTP Security Header để chống XSS, Clickjacking, MIME-sniffing.

## Các file

| File | Nội dung |
|---|---|
| `secure.example.com.before.conf` | Cấu hình cơ sở của đề bài |
| `secure.example.com.conf` | Cấu hình hoàn chỉnh, chép vào `/etc/nginx/sites-available/secure.example.com` |
| `snippets/security-headers.conf` | 3 chỉ thị `add_header`, chép vào `/etc/nginx/snippets/` |
| `demo/inheritance-trap.conf` | Bản cố tình sai để chứng minh bẫy kế thừa `add_header` (mục 4) |
| `app.py` | Backend giả lập ở `127.0.0.1:8080` |
| `run-output.txt` | Output thật khi chạy trong lab Ubuntu 24.04 |
| `headers_before.png` | Trước khi sửa: không có header bảo mật |
| `security_headers_curl.png` | Sau khi sửa: `curl -I` thấy đủ 3 header, kể cả trên trang lỗi 502 |
| `add_header_inheritance.png` | Bẫy kế thừa `add_header` và cách sửa |

Lab: container Ubuntu 24.04.5 LTS chạy systemd, `nginx 1.24.0`. Không có chứng chỉ thật cho `secure.example.com`, nên lab tạo chứng chỉ tự ký bằng `openssl` đúng tại đường dẫn của đề (`/etc/nginx/ssl/server.crt`, `/etc/nginx/ssl/server.key`). Client dùng `curl --cacert server.crt` để tin chứng chỉ đó (với chứng chỉ thật, bỏ `--cacert`).

## 1. Cấu hình hoàn chỉnh

`/etc/nginx/snippets/security-headers.conf`:

```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

`/etc/nginx/sites-available/secure.example.com`:

```nginx
server {
    listen 80;
    server_name secure.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name secure.example.com;

    ssl_certificate     /etc/nginx/ssl/server.crt;
    ssl_certificate_key /etc/nginx/ssl/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    include snippets/security-headers.conf;

    location / {
        proxy_pass http://localhost:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }

    location /static/ {
        proxy_pass http://localhost:8080;
        add_header Cache-Control "public, max-age=86400";
        include snippets/security-headers.conf;
    }
}
```

Viết thẳng 3 dòng `add_header` trong `server` cũng đúng. Tách ra snippet để dùng lại cho các site khác và cho các `location` có `add_header` riêng (mục 4).

## 2. Ý nghĩa từng header

| Header | Chống | Tác dụng |
|---|---|---|
| `X-Frame-Options: SAMEORIGIN` | Clickjacking | Trình duyệt chỉ cho phép trang được nhúng trong `<iframe>` của **cùng domain**. Trang lừa đảo không thể nhúng trang thanh toán vào iframe trong suốt để lừa người dùng bấm. (`DENY` cấm nhúng hoàn toàn; chuẩn mới tương đương là CSP `frame-ancestors 'self'`) |
| `X-Content-Type-Options: nosniff` | MIME-sniffing, một dạng XSS | Trình duyệt phải tin `Content-Type` server gửi, không tự đoán. Một file upload `avatar.jpg` có chứa JavaScript sẽ không bị chạy như script |
| `Strict-Transport-Security: max-age=31536000; includeSubDomains` | Tấn công hạ cấp xuống HTTP, đánh cắp cookie trên Wi-Fi công cộng | Trong 1 năm (31.536.000 giây), trình duyệt **tự chuyển mọi truy cập sang HTTPS**, kể cả khi người dùng gõ `http://`, và không cho bỏ qua cảnh báo chứng chỉ. `includeSubDomains` áp dụng cho mọi subdomain |

Các chi tiết cấu hình:

- **`always`**: mặc định `add_header` chỉ gửi kèm response mã 200, 201, 204, 206, 301, 302, 303, 304, 307, 308. Có `always` thì header được gửi cả với trang lỗi 404, 500, 502. Trong lab, khi backend tắt, trang `502 Bad Gateway` vẫn có đủ 3 header.
- **HSTS chỉ đặt trong block 443**: trình duyệt bỏ qua HSTS nhận qua HTTP thường, nên block port 80 chỉ redirect 301 sang HTTPS.
- **Cẩn thận với `includeSubDomains`**: mọi subdomain (kể cả `intranet.example.com` chưa có HTTPS) sẽ bị ép HTTPS trong 1 năm. Nên thử với `max-age` nhỏ (ví dụ 300) trước, chắc chắn rồi mới tăng lên 1 năm.

## 3. Kiểm chứng bằng `curl -I`

```bash
curl -I https://secure.example.com/
# lab (chứng chỉ tự ký):
curl -I --cacert server.crt https://secure.example.com/
```

`curl -I` gửi request `HEAD`, chỉ lấy phần header. Trước khi sửa:

```text
HTTP/1.1 200 OK
Server: nginx/1.24.0 (Ubuntu)
Content-Type: application/json
```

Sau khi sửa:

```text
HTTP/1.1 200 OK
Server: nginx/1.24.0 (Ubuntu)
Content-Type: application/json
X-Frame-Options: SAMEORIGIN
X-Content-Type-Options: nosniff
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

Trang lỗi khi backend chết (nhờ `always`):

```text
HTTP/1.1 502 Bad Gateway
X-Frame-Options: SAMEORIGIN
X-Content-Type-Options: nosniff
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

Lọc nhanh 3 header cần kiểm tra:

```bash
curl -sI https://secure.example.com/ | grep -iE 'x-frame-options|x-content-type-options|strict-transport-security'
```

![before](headers_before.png)

![after](security_headers_curl.png)

## 4. Bẫy: `add_header` không được kế thừa khi `location` có `add_header` riêng

Nginx chỉ kế thừa `add_header` từ cấp cha (`server`) **nếu cấp con không khai báo `add_header` nào**. `location /static/` thêm `Cache-Control` là đủ làm mất cả 3 header bảo mật ở đường dẫn đó. Kết quả thật với `demo/inheritance-trap.conf`:

```text
== /
X-Frame-Options: SAMEORIGIN
X-Content-Type-Options: nosniff
Strict-Transport-Security: max-age=31536000; includeSubDomains
== /static/app.js
Cache-Control: public, max-age=86400            <- 3 header bảo mật biến mất
```

Cách sửa: `include snippets/security-headers.conf;` lại trong mọi `location` có `add_header` riêng (cấu hình cuối cùng). Sau khi sửa, `/static/app.js` có đủ `Cache-Control` và 3 header bảo mật. Công cụ scan thường chỉ kiểm tra trang chủ nên dễ bỏ sót lỗi này; nên kiểm tra thêm vài đường dẫn tĩnh và API.

![inheritance](add_header_inheritance.png)

## 5. Lệnh áp dụng

```bash
sudo cp snippets/security-headers.conf /etc/nginx/snippets/
sudo cp secure.example.com.conf /etc/nginx/sites-available/secure.example.com
sudo ln -s /etc/nginx/sites-available/secure.example.com /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
curl -I https://secure.example.com/
```

Có thể kiểm tra thêm bằng công cụ online như securityheaders.com khi domain đã public. Các header nên cân nhắc thêm sau: `Content-Security-Policy` (chống XSS mạnh nhất nhưng phải thiết kế theo từng ứng dụng), `Referrer-Policy: strict-origin-when-cross-origin`, và `server_tokens off;` để ẩn phiên bản Nginx.
