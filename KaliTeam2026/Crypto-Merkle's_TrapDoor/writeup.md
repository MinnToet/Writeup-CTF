# Writeup: Merkle's Trapdoor (Crypto)

## Tóm tắt đề bài
Trong challenge "Merkle's Trapdoor" được cung cấp:

- Một ciphertext dưới dạng chuỗi hex:
```
1b99090e0a6109e30414099a090e0a6f211704f4060a20341b99058c060a1c2809d51cbd0a6104e60a6f1cbd21921c281b9921921cbd090320421cbd203f1b990a72
```
- Public key (mảng số) dùng cho knapsack:
```
{14, 5937, 140, 213, 3, 1403, 901, 2009}
```

Mục tiêu: giải mã ciphertext lấy được flag có dạng `KaliTeam{...}`.

## Phân tích
Đề bài gợi ý về Merkle–Hellman knapsack (tên challenge: "Merkle's Trapdoor"). Ý tưởng cơ bản của Merkle–Hellman: ciphertext là các tổng (sum) của một tập con (subset) của public key (mỗi phần tử public key nhân với bit 0/1), tức là mỗi số ciphertext tương ứng với một vector bit 8-bit. Nếu biết được thứ tự key phù hợp (và/hoặc private trapdoor), có thể ánh xạ mỗi tổng về vector bit tương ứng và ghép các bit theo nhóm 8 để ra byte của plaintext.

Ở bài này, public key được cho nhưng có thể bị hoán vị hoặc không ở dạng dễ giải ngược. Cách đơn giản nhưng hiệu quả là thử hoán vị các phần tử public key (8! = 40320 khả năng) rồi với mỗi hoán vị xây bảng ánh xạ từ tổng (sum) của mọi subset 8-bit (0..255) sang vector bit tương ứng. Nếu với hoán vị đó tất cả các giá trị ciphertext đều tồn tại trong bảng (không trùng lặp/không thiếu), ta có thể dịch từng giá trị về 8 bit và ghép thành bytes để nhận plaintext.

## Ý tưởng giải
1. Chia chuỗi hex ciphertext thành từng block 4 hex ký tự (tức 16-bit) và chuyển sang số nguyên (base 16) — đó là danh sách các tổng (sums).
2. Duyệt mọi hoán vị của public key (8 phần tử).
3. Với mỗi hoán vị, tạo bảng `table` mapping `sum -> bits` bằng cách lặp mask từ 0 đến 255:
   - Chuyển mask thành vector 8 bit (bit lớn nhất tương ứng index 0 trong mã gốc),
   - Tính `s = sum(bits[i] * key[i])`, lưu `table[s] = bits`.
4. Kiểm tra mọi giá trị ciphertext có nằm trong `table` không. Nếu tất cả đều có, chuyển mỗi bits sang một byte (cân nhắc cả hai hướng bit-order: thẳng và đảo) và ghép thành plaintext.
5. Kiểm tra plaintext thu được xem có chứa tiền tố `KaliTeam{` hay là chuỗi in được (printable). Nếu có, đó là kết quả.

Phương pháp brute-force này khả thi vì chỉ 8! hoán vị và với mỗi hoán vị chỉ cần duyệt 256 masks để xây bảng — tổng công sức nhỏ.

## Triển khai (mã đã sử dụng)
Mã Python chính (tóm tắt và giải thích):

- Đọc `PUB` (public key) và `cipher_hex` từ đề bài.
- Chia `cipher_hex` theo từng 4 ký tự hex, chuyển thành số nguyên: mỗi số là một tổng (các phần tử trong ciphertext list `vals`).
- Duyệt permutations của chỉ số 0..7 để hoán vị public key.
- Với mỗi hoán vị, xây `table` mapping `sum -> bits` bằng cách duyệt tất cả mask từ 0..255 (tương ứng 8-bit vector). Nếu hai mask khác nhau cho cùng sum thì sum đó sẽ bị ghi đè; tuy nhiên bài này chọn hoán vị đúng để tránh xung đột cho các sums thực sự xuất hiện trong ciphertext.
- Với mỗi giá trị ciphertext, tìm `bits` ứng với `sum` trong `table`; ghép bits thành byte (hàm bits_to_byte có thể đảo thứ tự bit nếu cần). Ghép các byte thành `data = bytes(out)`.
- Kiểm tra `data` có chứa `KaliTeam{` hay là tất cả ký tự in được; in ra và dừng.

Đoạn script đầy đủ có trong repository: solve.py

## Kết quả
Chạy script cho ra flag:

```
KaliTeam{M4rK14_h3lLm3n_Kn3ps3cK}
```

## Ghi chú thêm
- Cơ chế ở đây không cần biết các tham số private (như modul hoặc multiplier) của Merkle–Hellman vì thay vào đó ta thử hoán vị public key và dùng lookup table của mọi subset: kỹ thuật này tận dụng kích thước nhỏ (8 bit) của block.
- Nếu số lượng phần tử key lớn hơn (ví dụ 20+), phương pháp brute-force hoán vị sẽ không khả thi; cần dùng thuật toán giải subset-sum với trapdoor hoặc khai thác cấu trúc siêu tăng (superincreasing) để giải nhanh.

Nếu muốn, có thể thêm đoạn mã rút gọn để chạy nhanh, hoặc mở rộng writeup với phân tích về Merkle–Hellman (cách sinh public/private key, các tấn công điển hình, vì sao Merkle–Hellman dễ bị dò phá) — cho biết nếu muốn bổ sung.
