# t626-pro-v2-cfg-decryptor
เครื่องมือถอดรหัสไฟล์ backup (.cfg) สำหรับเราเตอร์ Skyworth T626 Pro V2 เพื่อดูค่าตั้งค่าและรหัส superadmin

สคริปต์ถอดรหัสไฟล์ backup romfile.cfg ที่ขึ้นต้นด้วย AES: แล้วสรุปออกมาเป็นตาราง HTML, CSV, Markdown หรือ Excel
ทดสอบกับอุปกรณ์เพียงรุ่นเดียวเท่านั้น ยังไม่ได้ทดสอบกับรุ่นอื่น
ใช้กับเครื่องที่ตัวเองเป็นเจ้าของเท่านั้น
สิ่งที่ต้องมี
Python 3.8 ขึ้นไป และ openssl ถ้าไม่มี openssl จะใช้ cryptography หรือ pycryptodome แทนก็ได้
ถ้าต้องการไฟล์ xlsx เพิ่ม openpyxl
ใช้งาน
python3 romfile_extract.py romfile.cfg \
  --mac F0:62:48:43:C5:FA \
  --sn T3THD1F8A29B

ผลลัพธ์ค่าเริ่มต้นคือ romfile.html
ตัวเลือกอื่นดูได้จาก --help
หมายเหตุ
ไฟล์ผลลัพธ์มีรหัสผ่านของอุปกรณ์อยู่ ใช้ --mask ก่อนแชร์ และอย่าเผยแพร่ไฟล์ cfg หรือค่า MAC กับ SN
License
MIT
