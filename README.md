# AdvPack Benchmark Runner

Repository điều phối các detector phát hiện malicious package trên benchmark AdverPack và lưu hồ sơ audit chất lượng dữ liệu. Định hướng nghiên cứu hiện hành là Benchmark + Evidence-Centric Detection. Snapshot V2 đang trong giai đoạn remediation và chưa đủ điều kiện cho toàn bộ đánh giá chính thức.

## Tiến độ và hồ sơ nghiên cứu

- [Báo cáo tiến độ AdverPack V2](RESEARCH_PROGRESS.md).
- [Data Quality Resolution](DATA_QUALITY_RESOLUTION.md) — bản điều tra DQ-01 đến DQ-08, ngày 17/12/2026.
- [Metadata r001](metadata/adverpack-v2/remediation/r001/README.md) — bản quyết định ban đầu, được giữ để tái lập lịch sử audit.
- [Metadata r002](metadata/adverpack-v2/remediation/r002/README.md) — release hiện hành, có phạm vi nghiệm thu DQ-01 và kết quả Evidence Recovery.
- [Paper audit V1](paper-audit/2026-12-03/README.md) — hồ sơ kết quả lịch sử ngày 03/12/2026.
- [Biên bản rà soát repository](REPO_AUDIT.md) — nội dung đã xóa, hiệu chỉnh và kết quả kiểm tra.

Các báo cáo `DATA_QUALITY_RESOLUTION.md`, `paper-audit/` và release r001 là bằng chứng có phiên bản được khóa SHA-256. Các kết luận mới về việc khôi phục manifest V1 và trạng thái DQ-01 nằm trong r002.

## Dataset V2 và điều kiện đánh giá

Bố cục của kho dữ liệu nghiên cứu cục bộ

```text
datasets/AdvPack_dataset_3500_7000_uit/dataset/
├── manifest.csv
├── benign/      # 7.000 gói gốc
├── malicious/   # 3.500 gói gốc
├── variants/    # 14 nhóm, 49.000 artifact vật lý
├── features/    # 15 bảng merged và các bảng raw
└── results/     # Báo cáo và kết quả đã lưu
```

| Trạng thái | Số lượng |
| --- | ---: |
| Gói gốc | 10.500 |
| Cặp đạt điều kiện lineage V2 và static `OK`, giữ `CANDIDATE` | 48.832 |
| Artifact `ORPHAN_VARIANT` cách ly | 168 |
| Vị trí `MISSING_VARIANT` cách ly | 168 |
| Feature `EXPECTED_ONLY` | 157.332 |
| Feature cách ly | 168 |
| OOF lịch sử, gồm 504 dòng cách ly | 472.500 |

DQ-01 đã nghiệm thu trong phạm vi `V2_LINEAGE_AND_STATIC_VALIDITY`. DQ-02 vẫn `BLOCKED` vì thiếu bằng chứng đầu vào lúc trích xuất feature. Exact duplicate xuyên fold, ground truth và behavioral evidence vẫn cần remediation. Số cặp ứng viên chỉ phản ánh điều kiện lineage và static đã nghiệm thu. [Verification r002](metadata/adverpack-v2/remediation/r002/verification.json)

Các file dataset và log thô được quản lý trong kho nghiên cứu cục bộ. Tái lập metadata cần các nguồn đã khóa trong `sources.sha256`, theo đường dẫn tương đối từ repository này. Kiểm tra nguồn và hướng dẫn tái lập có trong README của từng release.

## Mã nguồn trong repository

| Thành phần | Phạm vi |
| --- | --- |
| `benchmark_runner.py` | Đọc manifest cặp CSV/JSONL, điều phối adapter và ghi prediction record. |
| `baselines/` | Cấu trúc dữ liệu và adapter của các detector ngoài repository. |
| `scripts/build_manifest.py` | Tạo danh sách cặp ứng viên theo đường dẫn trong layout V1 lịch sử (`levels/`, `strategies/`). |
| `scripts_rag/`, `scripts_killing_two_birds/` | Giao diện tới các project detector tương ứng. |
| `metadata/`, `paper-audit/` | Các hồ sơ nghiên cứu, khóa nguồn, quyết định chất lượng và kết quả audit đã lưu. |

Runner và script tạo cặp được xây dựng theo layout V1. Thư mục `datasets/datasetAdvPack/`, manifest `datasets/manifest_advpack_pairs.csv` và manifest pilot cũ thuộc bố cục lịch sử. Chúng vắng tại các đường dẫn đó trong workspace hiện hành. Layout V2 cũng cần eligibility và lineage đã xác minh trước khi tạo tập đánh giá.

Script tạo manifest chỉ ghi cặp ứng viên dựa trên đường dẫn. Nó bỏ qua cặp mơ hồ và từ chối tạo output khi tập ứng viên rỗng. Xác minh hai digest và các điều kiện benchmark diễn ra ở lớp audit riêng.

Runner đọc các trường `package_id`, `original_path` và `adversarial_path` trong manifest cặp. Bảng `pair_eligibility.csv` lưu quyết định audit của V2. Manifest chạy từ tập V2 đủ điều kiện vẫn đang chờ nghiệm thu.

### Detector và cấu hình

| Detector | Cấu hình và trạng thái |
| --- | --- |
| RAG | `ADVPACK_RAG_ROOT`, `ADVPACK_RAG_PYTHON`. Adapter ánh xạ verdict đã trả về thành prediction, giữ lỗi thiếu hoặc sai dữ liệu. |
| EMPHunter | `ADVPACK_EMPHUNTER_ROOT`, `ADVPACK_EMPHUNTER_PYTHON`, `ADVPACK_EMPHUNTER_MODEL`. Cần project, dependency và model tương ứng. |
| Killing Two Birds | `ADVPACK_KTB_ROOT`, `ADVPACK_KTB_PYTHON`, `ADVPACK_KTB_MODEL`. Cần project detector và checkpoint riêng. |
| DySec | Adapter tùy biến chỉ dùng kết quả từ cấu hình bên ngoài có `ADVPACK_DYSEC_COMMAND`. Command được phân tích thành danh sách đối số trực tiếp. Khi thiếu cấu hình, trạng thái là `not_configured`. |

Môi trường detector lịch sử và checkpoint cần được chứng thực theo từng experiment. Việc có adapter trong repo chưa chứng minh detector đã chạy thành công trên V2.

### Prediction record

Runner lưu đường dẫn hai phía, tên baseline, score, nhãn detection, thời gian, `status`, `error` và `completed_at`. Đầu ra thiếu hoặc không hợp lệ được ghi trạng thái lỗi, với score và detection để trống. `status=ok` phản ánh adapter hoàn thành. Các trường static validity, behavioral evidence và eligibility nằm trong các nguồn metadata tương ứng.

- `--dry-run` kiểm tra luồng xử lý manifest và ghi CSV, không gọi detector.
- `--skip-existing` chỉ bỏ qua job `ok` có cùng baseline và khóa cặp, gồm hai đường dẫn, level, strategy và seed. Khóa này chưa chứng thực hash artifact hoặc phiên bản model, nên một experiment thay đổi cần output riêng.
- `--only-ok` xuất tập kết quả thành công theo lựa chọn người dùng. Báo cáo đầy đủ lỗi và độ phủ cần lưu cả các trạng thái còn lại.

Runner dispatch tới các detector bên ngoài và không cung cấp cơ chế cách ly thực thi tự động. Các phép đánh giá có mã độc thực tế yêu cầu môi trường lab được quản lý phù hợp.

## Kết quả lịch sử và phạm vi xác minh

Hồ sơ paper-audit V1 dùng 7.000 cặp đã có prediction record. Gồm 6.832 cặp `OK` theo static validation và 168 cặp `STATIC_FAIL`. Các số đếm chính của Table 5 đã được đối chiếu lại từ ba CSV dự đoán đã lưu và 15 manifest V1 khôi phục được. Digest tại thời điểm detector chạy và bốn log sweep runtime V1 vẫn thiếu bằng chứng trực tiếp. Các số liệu về runtime trong hồ sơ là kết quả được ghi lại từ giai đoạn lịch sử.

Tập đánh giá V2 cần thêm căn cứ feature provenance, phân hoạch độc lập, ground truth và phạm vi bằng chứng hành vi trước khi công bố kết luận benchmark chính thức.
