# Biên bản rà soát repository Benchmark

Phạm vi của lần rà soát là 41 tệp được Git quản lý ở commit `7d192f7`, bao gồm mã nguồn runner, adapter, tài liệu, workbook Table 5 và hai release metadata. Các manifest và prediction CSV cục bộ được đối chiếu ở chế độ đọc. Kiểm tra chức năng của mã nguồn sử dụng dữ liệu giả lập vô hại, không gọi các detector hoặc thực thi package trong dataset.

## 1. Tệp đã xóa

| Tệp | Lý do xóa |
| --- | --- |
| `scripts_dynamic/Dockerfile` | Dockerfile thuộc helper dynamic chưa được runner sử dụng. Entry point và cách helper tham chiếu sample cũng thiếu hợp đồng nhất quán. |
| `scripts_dynamic/sandbox.py` | `run_sample` có 0 nơi gọi trong repository. `SandboxConfig` được truyền vào runner nhưng hàm `execute` bỏ qua đối tượng này. Giữ helper cùng CLI khiến người dùng hiểu sai về cách ly thực thi. |
| `scripts_dynamic/__init__.py` | Package marker của helper đã bỏ. |
| `scripts_dysec/invoke_dysec.py` | Helper chỉ thu trace, cài package và kết thúc với `model_status=unavailable`. Nhánh tự động vì vậy thiếu prediction hợp lệ và có thể gây tác động lên môi trường máy chạy. |
| `scripts_dysec/__init__.py` | Package marker của helper DySec đã bỏ. |

Ba tệp bytecode sinh tự động còn sót ở `scripts_dynamic/__pycache__/` và `scripts_dysec/__pycache__/` cũng đã được dọn cục bộ. Chúng thuộc `.gitignore` và không được Git quản lý.

Các tệp trên vẫn có phiên bản lịch sử trong Git. Adapter DySec tùy biến theo hợp đồng đầu ra bên ngoài vẫn tồn tại và trả `not_configured` khi thiếu cấu hình.

Các thành phần không có tác dụng cũng được bỏ khỏi mã nguồn hiện hành gồm `--sandbox-image`, `--sandbox-timeout`, tham số `SandboxConfig`, biến `ADVPACK_KTB_COMMAND` chưa được sử dụng, cấu hình cho nhánh DySec tự động đã bỏ và hai import `sys` dư. Lệnh cũ truyền tùy chọn sandbox đã bỏ sẽ nhận lỗi tham số. Runner hiện không đưa ra cam kết cách ly tự động.

## 2. Nội dung tài liệu đã xóa hoặc hiệu chỉnh

| Nội dung cũ | Bằng chứng đối chiếu | Thay đổi |
| --- | --- | --- |
| Khẳng định dataset local hiện nằm tại `datasets/datasetAdvPack/`, có sẵn `manifest_advpack_pairs.csv` và `manifest_pilot.csv`. | Cả ba đường dẫn đều vắng trong workspace hiện hành. Snapshot V2 có layout `datasets/AdvPack_dataset_3500_7000_uit/dataset/`. | Xóa lời khẳng định hiện có và các lệnh pilot/full-run dựa trên đường dẫn vắng. Ghi layout V1 là lịch sử. |
| Gọi toàn bộ 7.000 cặp V1 là cặp hợp lệ. | Manifest V1 đã khôi phục có 6.832 cặp `OK` và 168 cặp `STATIC_FAIL`. | Ghi đúng số bản ghi đã chấm, số đạt static và số có điều kiện chưa đạt. |
| Ví dụ score `0.82`/`0.23`, adapter minh họa dùng `score_one` và threshold `0.5`. | Các giá trị chỉ là ví dụ trong README, thiếu nguồn thực nghiệm. | Xóa ví dụ để giảm nguy cơ nhầm với dữ liệu nghiên cứu. |
| Đoạn hướng dẫn môi trường lặp lại, hard-code đường dẫn trên máy tác giả và các lệnh riêng từng model. | Repo chứa adapter, còn project detector, môi trường và checkpoint là nguồn ngoài repo. | Dùng bảng tên biến cấu hình và phạm vi chức năng đã kiểm tra từ mã nguồn. |
| Mô tả đã đối chiếu digest của V1 và V2 chưa nêu đủ phạm vi. | Các manifest đã khóa cho thấy digest ghi nhận trùng khớp. Log lúc chạy V1 thiếu digest. | Ghi rõ trong `RESEARCH_PROGRESS.md` rằng kết quả áp dụng cho digest trong manifest. |

## 3. Lỗi tính đúng đã hiệu chỉnh

- `baselines/model_adapters.py` từng dùng score mặc định bằng 0 khi RAG thiếu `analysis.score`, và xem verdict hoặc nhãn không nhận dạng được là prediction âm. Nay phép đọc yêu cầu trường bắt buộc, score hữu hạn trong miền hợp lệ và nhãn đã xác định.
- EMPHunter và Killing Two Birds từng lấy dòng đầu tiên khi có nhiều prediction. Nay yêu cầu đúng một dòng output cho giao diện chấm một artifact. Với output thiếu hoặc sai, adapter ghi kết quả `error` và để trống score/detection.
- JSON trả về từ command tùy biến từng dùng `bool(...)` trực tiếp. Chuỗi `false` có thể bị diễn giải thành `True`. Nay chấp nhận rõ boolean, giá trị nhị phân và biểu diễn chuỗi nhị phân hợp lệ.
- `--skip-existing` từng xác định job bằng `package_id` và `baseline`. Nay khóa resume còn gồm hai đường dẫn, `level`, `strategy`, `seed` để một job khác đường dẫn không bị nhầm là đã hoàn tất. Đây vẫn là khóa record, cần fingerprint artifact và cấu hình model riêng để chứng minh provenance đầy đủ.
- `scripts/build_manifest.py` từng chọn tùy ý ứng viên đầu tiên khi nhiều artifact gốc cùng khớp tên và phiên bản. Nay chỉ giữ filename match duy nhất hoặc một ứng viên duy nhất, kiểm tra lại đuôi file và từ chối output rỗng/đường dẫn V1 không tồn tại. Các cặp tạo ra vẫn là ứng viên theo đường dẫn.
- Adapter RAG truyền đường dẫn project đã resolve cho helper để đảm bảo `ADVPACK_RAG_ROOT` được áp dụng nhất quán. Việc chạy detector trong môi trường ngoài repository chưa được kiểm tra ở lần audit này.
- Command DySec bên ngoài được tách thành danh sách đối số trước khi thay khóa đường dẫn. Điều này loại bỏ việc đưa trực tiếp tên artifact vào shell. Các cấu hình command cũ phụ thuộc shell expansion hoặc pipeline cần được rà soát trước khi dùng lại.

## 4. Số liệu nghiên cứu đã đối chiếu

| Kiểm tra | Kết quả |
| --- | --- |
| DQ-01/DQ-02 và release metadata | Tái lập `r001` và `r002` từ source lock, so sánh byte-for-byte tất cả 7 và 9 tệp sinh tự động tương ứng. Cả hai đều đạt. |
| Source lock r002 | Toàn bộ 99 SHA-256 nguồn khớp các tệp đã lưu trong workspace. |
| Table 5 V1 | Ba log có đúng 7.000 khóa cặp và `status=ok`. Đối chiếu với 14 manifest biến thể V1, thu được 6.832 cặp static `OK` và 168 `STATIC_FAIL`. Bốn số đếm theo cặp (`n11`, `n10`, `n01`, `n00`) của cả ba detector trên tập static `OK` khớp bảng paper-audit. |
| RAG lịch sử | 14.000 prediction record của hai phía khớp quy tắc threshold được ghi trong hồ sơ lịch sử. |
| Workbook V1 | Ba dòng Table 5 trên tập static `OK` khớp bốn số đếm trong CSV đối chiếu. Kiểm tra thành phần workbook không phát hiện macro hoặc tệp thực thi. |
| V2 class/source | 10.500 danh tính gốc gồm 7.000 benign và 3.500 malicious. Có 10.499 SHA-256 gốc khác nhau. Vẫn tồn tại một cụm exact duplicate xuyên fold. |
| Phạm vi nghiệm thu | DQ-01 `RESOLVED_WITH_SCOPE` trong V2; DQ-02 `BLOCKED`. |

Tham chiếu [hồ sơ Table 5](paper-audit/2026-12-03/README.md), [workbook](paper-audit/2026-12-03/table-5-va-do-phu.xlsx), [manifest nguồn đã khóa](metadata/adverpack-v2/remediation/r002/sources.sha256) và [verification r002](metadata/adverpack-v2/remediation/r002/verification.json).

## 5. Hồ sơ giữ để bảo toàn provenance

Ba cặp CSV `feature_lineage.csv`, `feature_comparisons.csv` và `oof_eligibility.csv` có cùng SHA-256 trong r001 và r002. Các bản ghi này được kế thừa có chủ đích. R002 khóa cả release r001 làm nguồn tái lập, nên hai phiên bản là hai bộ bằng chứng có cùng nội dung ở các bảng kế thừa. Các blob trùng nội dung được Git lưu chung.

`DATA_QUALITY_RESOLUTION.md` và `paper-audit/2026-12-03/README.md` thuộc source lock của release. Những mô tả tại thời điểm điều tra ban đầu được giữ theo phiên. Kết quả Evidence Recovery mới nhất và phạm vi nghiệm thu đã được ghi ở r002. Thay đổi các tệp khóa sẽ làm mất khả năng đối chiếu đúng phiên audit trước.

## 6. Kiểm tra kỹ thuật

- Parse được toàn bộ 12 tệp Python trước dọn dẹp và 8 tệp Python còn lại sau dọn dẹp.
- Chín nhóm kiểm tra bằng fixture vô hại đều đạt, gồm validation score/label, kiểm tra output RAG, EMPHunter, Killing Two Birds, DySec chưa cấu hình, cặp đường dẫn mơ hồ, resume theo đúng cặp, manifest rỗng và truyền đối số trực tiếp cho command ngoài.
- Hai builder metadata trong README được trích và chạy lại ở thư mục tạm, với đầy đủ source lock gốc.
- Kiểm tra mẫu credential phổ biến trên các tệp text được Git quản lý không phát hiện chuỗi khớp các mẫu đã kiểm tra. Đây là phép rà mẫu giới hạn.

## 7. Những kết luận còn thiếu căn cứ

- Ảnh chụp runtime V1 được mô tả trong paper-audit có 1.952 lượt kiểm tra, trong đó 1.939 đạt. Bốn CSV sweep gốc hiện vẫn chưa tìm được. Các số này mang phạm vi báo cáo lịch sử và chưa được kiểm chứng lại từ trace nguồn trong lần rà soát này.
- Ba liên kết đường dẫn cục bộ trong paper-audit V1 hiện không còn đích tại vị trí gốc. Manifest V1 đã được tìm lại trong bản lưu EMPHunter và ghi đường dẫn cùng hash trong r002. Manifest cặp V1 và đường dẫn tài liệu sweep cũ vẫn chưa được khôi phục tại vị trí tham chiếu.
- Các giá trị MalGuard được trích từ reviewer trong hồ sơ cũ thiếu nguồn reviewer và prediction record V1 để đối chiếu trực tiếp. Chưa có cơ sở dùng chúng làm kết quả đã xác minh.
- DQ-02 thiếu input SHA-256, extraction run và extractor version. OOF đang là kết quả của split lịch sử. Các claim về benchmark V2 độc lập, temporal/family-disjoint, hoặc hiệu năng trên tập đã xác minh động vẫn thiếu điều kiện nghiệm thu.
- Runner điều phối các detector ngoài repository. Kiểm tra bằng fixture xác minh hợp đồng đầu vào/đầu ra và luồng metadata trong phạm vi test. Tính tương thích với phiên bản detector đã triển khai cần kiểm tra riêng trong lab được quản lý. Lệnh tùy biến DySec do người vận hành cung cấp cũng chưa được xác minh trong lần này.

Dataset gốc và các release đã khóa được dùng làm nguồn kiểm tra. Các hiệu chỉnh trong lần này tập trung vào mã nguồn runner, tài liệu hiện hành và việc bỏ thành phần dư thừa.
