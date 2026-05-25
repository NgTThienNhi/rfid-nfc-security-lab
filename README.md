RFID/NFC Security Lab

RFID/NFC Security Lab là một môi trường thực nghiệm và mô phỏng an toàn thông tin chuyên sâu, được thiết kế để phân tích các lỗ hổng bảo mật cố hữu trên giao thức và phần cứng của công nghệ RFID (125 kHz) và NFC (13.56 MHz). Dự án sử dụng ngôn ngữ Python kết hợp kiến trúc Socket TCP để mô phỏng chính xác luồng giao tiếp vô tuyến giữa Thẻ (Tag), Đầu đọc (Reader) và Máy chủ kiểm soát truy cập (Access Control Server), đồng thời trực quan hóa toàn bộ quá trình khai thác và phòng thủ qua một giao diện Flask Dashboard.

📌 Thành phần hệ thống và Kiến trúc
Hệ thống được module hóa thành các dịch vụ độc lập giao tiếp qua Socket TCP:

Access Control Server (Cổng 7001): Trung tâm xử lý logic, xác thực danh tính từ các đầu đọc, quản lý cơ sở dữ liệu thẻ và cấp quyền truy cập.

RFID Tag Simulator (Cổng 6001): Mô phỏng thẻ RFID 125 kHz (chuẩn EM4100) truyền UID tĩnh dưới dạng bản rõ (plaintext).

NFC Tag Simulator (Cổng 6011): Mô phỏng thẻ NFC 13.56 MHz hỗ trợ định dạng dữ liệu NDEF (URI, Text, vCard) và các phân vùng nhớ kiểm soát truy cập.

Flask Dashboard: Giao diện web trực quan giúp theo dõi trạng thái hệ thống, log truy cập theo thời gian thực và kích hoạt các kịch bản tấn công/phòng thủ.

🔍 Danh mục kịch bản thực nghiệm
1. Kịch bản tấn công (Attack Simulations)
Dự án triển khai mô phỏng 6 hình thức tấn công phổ biến trong thực tế an ninh mạng:

Eavesdropping (Nghe lén thụ động): Sử dụng công cụ lắng nghe kênh truyền để thu thập UID tĩnh và bản ghi NDEF rõ trên đường truyền vô tuyến mà không cần tương tác với hệ thống.

Replay Attack (Tấn công phát lại): Ghi lại gói tin chứa UID hợp lệ thu được từ quá trình nghe lén, sau đó phát lại dữ liệu này tới đầu đọc để đánh lừa máy chủ mở cửa.

RFID Cloning (Nhân bản thẻ): Trích xuất UID tĩnh từ thẻ gốc và sao chép trực tiếp sang một phôi thẻ trống (như dòng thẻ T55x7 hỗ trợ ghi đè) để tạo ra bản sao vật lý hoàn chỉnh.

Relay Attack (Tấn công chuyển tiếp): Sử dụng hai thiết bị proxy trung gian (một đặt gần thẻ nạn nhân, một đặt gần đầu đọc hệ thống) để bắc cầu chuyển tiếp tín hiệu theo thời gian thực, vượt qua khoảng cách vật lý của công nghệ NFC.

NDEF Injection (Chèn dữ liệu độc hại): Khai thác các thẻ NFC chưa cấu hình khóa ghi (Lock bytes) để thực hiện Data Tampering – ghi đè URL lừa đảo hoặc dữ liệu dị thường (malformed data) nhằm tấn công từ chối dịch vụ (DoS) đầu đọc.

UID Brute-force (Tấn công vét cạn): Tận dụng tốc độ xử lý của máy tính để liên tục gửi các chuỗi UID ngẫu nhiên lên máy chủ kiểm soát nhằm dò tìm ID hợp lệ.

2. Giải pháp phòng thủ (Defense Simulations)
Tương ứng với mỗi lỗ hổng, Lab cung cấp các cơ chế phòng vệ chuẩn công nghiệp:

Anti-replay Token / Timestamp: Bổ sung các giá trị dùng một lần (Nonce) và nhãn thời gian để vô hiệu hóa các gói tin cũ bị phát lại.

AES Challenge-Response (Xác thực hai chiều): Thay thế xác thực UID tĩnh bằng giao thức bắt tay mật mã động. Đầu đọc và thẻ chứng minh danh tính thông qua việc giải mã và mã hóa một chuỗi thử thách bằng khóa bí mật AES dùng chung.

NDEF HMAC Signing (Xác minh tính toàn vẹn): Sử dụng mã băm HMAC kết hợp khóa bí mật để ký điện tử lên các bản ghi NDEF, giúp đầu đọc phát hiện ngay lập tức nếu dữ liệu bị thay đổi.

NFC Write Protection (Khóa bộ nhớ): Mô phỏng việc cấu hình các Access Bits và ghi lệnh khóa (Lock Bytes) để chuyển phân vùng nhớ của thẻ sang chế độ Read-only, chống lại tấn công NDEF Injection.

🛠 Yêu cầu hệ thống
Hệ điều hành: Ubuntu 22.04 LTS (hoặc các bản phân phối Linux tương đương)

Ngôn ngữ: Python 3.8+

Thư viện cốt lõi: Flask, Khóa mật mã (PyCryptodome nếu có sử dụng cho cấu phần AES), Socket, Threading.

🚀 Hướng dẫn cài đặt và Khởi chạy
1. Khởi tạo môi trường ảo và Cài đặt thư viện
Mở terminal và thực hiện các lệnh sau:

Bash
# Di chuyển vào thư mục dự án
cd rfid-nfc-security-lab

# Khởi tạo môi trường ảo Python
python3 -m venv venv

# Kích hoạt môi trường ảo
source venv/bin/activate

# Cập nhật pip và cài đặt các gói phụ thuộc
pip install --upgrade pip
pip install -r requirements.txt
2. Khởi chạy hệ thống Lab
Hệ thống yêu cầu các thành phần dịch vụ chạy song song. Bạn có thể mở nhiều tab terminal (đã kích hoạt venv) hoặc viết một script bash (run_lab.sh) để kích hoạt:

Bash
# Tab 1: Khởi chạy Access Control Server
python3 server.py

# Tab 2: Khởi chạy mô phỏng thẻ RFID
python3 rfid_tag.py

# Tab 3: Khởi chạy mô phỏng thẻ NFC
python3 nfc_tag.py

# Tab 4: Khởi chạy giao diện Flask Dashboard
python3 app.py
Sau khi khởi chạy thành công, mở trình duyệt web và truy cập vào địa chỉ: http://127.0.0.1:5000 để bắt đầu tương tác với Dashboard bảo mật.

📂 Cấu trúc thư mục dự án
Plaintext
├── app.py                  # Mã nguồn chính điều hướng Flask Dashboard
├── server.py               # Access Control Server (Cổng 7001)
├── rfid_tag.py             # Dịch vụ mô phỏng RFID Tag (Cổng 6001)
├── nfc_tag.py             # Dịch vụ mô phỏng NFC Tag (Cổng 6011)
├── attacks/                # Thư mục chứa các kịch bản mã nguồn tấn công
│   ├── eavesdropper.py     # Tấn công Nghe lén (Eavesdropping)
│   ├── replay_attack.py    # Tấn công Phát lại (Replay)
│   ├── ndef_injector.py    # Tấn công Chèn mã NDEF
│   └── brute_force.py      # Tấn công Vét cạn UID
├── defenses/               # Thư mục chứa các module mã hóa và phòng thủ
│   ├──       
│   └── 
├── templates/              # Giao diện HTML cho Flask Dashboard
├── static/                 # File CSS/JS phục vụ giao diện
├── requirements.txt        # Danh sách các thư viện Python cần thiết
└── README.md               # Tài liệu hướng dẫn dự án

📝 Khuyến cáo (Disclaimer)
Dự án này được xây dựng hoàn toàn phục vụ cho mục đích nghiên cứu học thuật, giáo dục và kiểm thử an toàn thông tin (Pentest) trong môi trường giả lập cô lập. Mọi hành vi áp dụng các kỹ thuật và mã nguồn này để tấn công, phá hoại các hệ thống kiểm soát truy cập vật lý thực tế mà không có sự cho phép đều là vi phạm pháp luật. Người phát triển không chịu bất kỳ trách nhiệm nào đối với những thiệt hại do việc sử dụng sai mục đích các công cụ trong dự án này gây ra.
