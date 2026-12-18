# AdverPack V2 · Remediation r002

Release metadata cho DQ-01 và DQ-02, kế thừa snapshot V2 và các quyết định của [r001](../r001/README.md). DQ-01 đã được nghiệm thu trong phạm vi `V2_LINEAGE_AND_STATIC_VALIDITY`. DQ-02 tiếp tục `BLOCKED`. Trạng thái theo issue và các giới hạn được lưu trong [issue_status.csv](issue_status.csv).

## Bảng và khóa

| Tệp | Nội dung |
| --- | --- |
| [pair_eligibility.csv](pair_eligibility.csv) | 49.168 quyết định trên 49.000 artifact biến thể vật lý và 168 vị trí cặp V2 thiếu artifact. Khóa `decision_id` kế thừa từ r001. |
| [historical_provenance.csv](historical_provenance.csv) | 15 dòng `V1_MANIFEST_PIN` và 7.000 dòng `CORE_VARIANT_DIGEST_MATCH`. Khóa `evidence_id` duy nhất. Dòng digest nối bảng cặp bằng `pair_decision_id`. |
| [core_snapshot_diff.csv](core_snapshot_diff.csv) | 512 danh tính malicious core, khóa `(canonical_name, package_version)`. Gồm 488 `SHARED`, 12 `V1_ONLY` và 12 `V2_ONLY`. |
| [feature_lineage.csv](feature_lineage.csv) | 157.500 dòng kế thừa byte-for-byte từ r001. |
| [feature_comparisons.csv](feature_comparisons.csv) | 1.081 phép đối chiếu đã lưu từ r001. |
| [oof_eligibility.csv](oof_eligibility.csv) | 472.500 dòng lịch sử kế thừa byte-for-byte từ r001. |
| [release.json](release.json), [sources.sha256](sources.sha256) | Phiên bản, mapping tệp nguồn và SHA-256 của nguồn đã khóa. |
| [verification.json](verification.json), [CHANGELOG.md](CHANGELOG.md) | Kết quả tái lập và thay đổi so với r001. |

`source_references` trong `release.json` giải nghĩa đường dẫn nguồn. Các trường số dòng trong CSV là số dòng vật lý cuối của bản ghi nguồn, tính từ 1 gồm cả header. `paper_audit_line` trỏ tới dòng hash của manifest đã khôi phục trong `source_references.v1_paper_audit_lock`. Đường dẫn trong `sources.sha256` tính từ gốc BenchMark-Runner.

## DQ-01 · Phạm vi nghiệm thu

- **48.832** `MATCHED_PAIR` tiếp tục `CANDIDATE` sau khi xác minh lineage và static `OK`. Có **168** `ORPHAN_VARIANT` lịch sử cách ly và **168** `MISSING_VARIANT` cách ly ở mức vị trí cặp. Điều kiện sử dụng feature và kết quả đánh giá vẫn áp dụng theo issue tương ứng.
- **15 manifest V1** được đọc từ bản lưu EMPHunter ở `../EMPHunter/PyPI/datasetAdvPack/`. SHA-256 của từng manifest khớp hash ghi trong [paper-audit](../../../../paper-audit/2026-12-03/sources.sha256). Manifest gốc giữ 1.500 danh tính. Mỗi manifest biến thể giữ 500 danh tính malicious core.
- **7.000 digest biến thể** trùng giữa manifest V1 và V2, gồm 6.832 `MATCHED_PAIR` và 168 `ORPHAN_VARIANT`. Các trường `v1_recorded_*` và `v2_recorded_variant_sha256` mô tả digest đã ghi theo snapshot. `v2_variant_claimed_original_sha256` giữ claim của manifest biến thể. Các mục `NO_V2_ORIGINAL` thiếu gói gốc V2 tương ứng.
- `provenance_scope=V1_PINNED_MANIFEST_DIGEST_MATCH` thay thế trạng thái lịch sử của đúng 168 orphan trong bảng cặp. Ba log chấm V1 nối theo nhóm và khóa đường dẫn ở `runtime_evidence_scope=V1_PATH_KEY_ONLY`. `runtime_original_sha256` và `runtime_variant_sha256` để trống vì thiếu chứng thực digest tại thời điểm chấm.
- 488 danh tính `SHARED` có cùng SHA-256 gốc. Hai tập 12 danh tính `V1_ONLY` và `V2_ONLY` mang `REPLACEMENT_HISTORY_UNKNOWN`. Hồ sơ thay danh sách theo từng gói, lý do, manifest cặp V1 riêng và bốn log sweep vẫn chưa xác minh.

## DQ-02 · Lineage và schema của feature

Giữ **157.332 `EXPECTED_ONLY`**, **168 feature cách ly** và **504 OOF cách ly**. Cả 472.500 dòng OOF vẫn thuộc kết quả lịch sử của split cũ. Trường `input_artifact_sha256` để trống trên toàn bộ feature lineage vì thiếu bằng chứng trích xuất theo dòng.

Fingerprint `feature_schema_sha256` mô tả header có thứ tự của 48 CSV đã lưu. Header có `Package Name` và 141 cột số. Hai model JSON CrossLang ghi `version=[1,6,1]`, 140 đầu vào và thiếu danh sách tên feature. Phiên bản lưu model, phiên bản extractor lịch sử và fingerprint schema được ghi ở các trường riêng trong `release.json`. Ánh xạ 141 cột số sang 140 đầu vào chưa xác minh. `rel_tol=1e-9` và `abs_tol=1e-12` là quy tắc đối chiếu của audit r001. Cấu hình numeric precision, môi trường và phiên bản extractor tại lúc trích xuất vẫn chưa xác định.

## Tái lập

Từ gốc BenchMark-Runner với Python 3.12, giữ bố cục nguồn như trong `sources.sha256`, gồm bản lưu EMPHunter ở thư mục cha và release r001. Trình tạo chỉ đọc nguồn và ghi kết quả vào một thư mục mới. Chín tệp metadata sinh tự động được đối chiếu byte-for-byte.

```bash
set -euo pipefail
r002=metadata/adverpack-v2/remediation/r002
scratch=$(mktemp -d)
sha256sum --check --quiet "$r002/sources.sha256"
sed -n '/^```python$/,/^```$/p' "$r002/README.md" | sed '1d;$d' > "$scratch/builder.py"
python3 -I "$scratch/builder.py" --repo "$PWD" --output "$scratch/replay" --lock "$r002/sources.sha256"
for name in release.json sources.sha256 pair_eligibility.csv historical_provenance.csv core_snapshot_diff.csv feature_lineage.csv feature_comparisons.csv oof_eligibility.csv issue_status.csv; do
    cmp "$r002/$name" "$scratch/replay/$name"
done
```

<details>
<summary>Trình tạo metadata r002</summary>

```python
"""Build AdverPack r002 from r001, V2 metadata, and the pinned V1 manifests."""

import argparse
from collections import Counter
import csv
from hashlib import file_digest, sha256
import json
from pathlib import Path, PurePosixPath
import re
import shutil

PARENT = Path('metadata/adverpack-v2/remediation/r001')
DATASET = Path('datasets/AdvPack_dataset_3500_7000_uit/dataset')
V1_BACKUP = Path('../EMPHunter/PyPI/datasetAdvPack')
PAPER_LOCK = Path('paper-audit/2026-12-03/sources.sha256')
MODEL_ROOT = DATASET / 'results/retrain/crosslang/models'
MODELS = (MODEL_ROOT / 'cross_language_retrained.json', MODEL_ROOT / 'py_mono_retrained.json')
INHERITED_TABLES = ('feature_lineage.csv', 'feature_comparisons.csv', 'oof_eligibility.csv')
ARCHIVE_SCOPE = 'V1_PINNED_MANIFEST_DIGEST_MATCH'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open('rb') as source:
        return file_digest(source, 'sha256').hexdigest()


def rows(path):
    with path.open(newline='', encoding='utf-8') as source:
        reader = csv.DictReader(source)
        for row in reader:
            yield reader.line_num, row


def write_csv(path, fields, records):
    with path.open('w', newline='', encoding='utf-8') as output:
        writer = csv.writer(output, lineterminator='\n')
        writer.writerow(fields.split())
        writer.writerows(records)


def identity(row):
    return re.sub(r'[-_.]+', '-', row['package_name']).lower(), row['version']


def tail(path):
    return PurePosixPath(path).parts[-3:]


def scenario(folder):
    key = folder.split('-', 1)[0]
    return 'v' + key[1:] if key.startswith('s') else key


def find_v1_manifests(repo):
    manifests = {}
    prefix = 'BenchMark-Runner/datasets/datasetAdvPack/'
    for line, text in enumerate((repo / PAPER_LOCK).read_text(encoding='utf-8').splitlines(), 1):
        expected, path = text.split(maxsplit=1)
        if path.startswith(prefix):
            relative = PurePosixPath(path.removeprefix(prefix))
            source = V1_BACKUP / relative
            key = 'original' if relative.name == 'package_manifest.csv' else scenario(relative.parent.name)
            require(key not in manifests and (repo / source).is_file(), f'Missing or duplicate V1 manifest: {source}')
            manifests[key] = (source, expected, line)
    require(len(manifests) == 15 and 'original' in manifests, 'Expected original and 14 V1 variant manifests')
    return manifests


def locked_inputs(repo, parent_report, base_file_names, v1_manifests):
    parent_lock = {}
    for text in (repo / PARENT / 'sources.sha256').read_text(encoding='utf-8').splitlines():
        expected, path = text.split('  ', 1)
        parent_lock[Path(path)] = expected
    sources = set(parent_lock) | {PARENT / x for x in base_file_names} | {v[0] for v in v1_manifests.values()} | set(MODELS)
    hashes = {path: digest(repo / path) for path in sorted(sources)}
    for path, expected in parent_lock.items():
        require(hashes[path] == expected, f'r001 source changed: {path}')
    for name, expected in parent_report['deliverable_sha256'].items():
        require(hashes[PARENT / name] == expected, f'r001 artifact changed: {name}')
    for path, expected, _ in v1_manifests.values():
        require(hashes[path] == expected, f'V1 manifest fails paper-audit pin: {path}')
    return hashes


def originals_for_diff(repo, out, old_source, new_source):
    v1 = {identity(row): (line, row) for line, row in rows(repo / old_source)}
    v2 = {identity(row): (line, row) for line, row in rows(repo / new_source) if row['source'] == 'core'}
    require(len(v1) == len(v2) == 1500, 'Unexpected original core manifest sizes')
    require(all(v1[key][1]['label'] == v2[key][1]['label'] for key in v1.keys() & v2.keys()),
            'Original V1/V2 core label conflict')
    benign_v1 = {key for key, (_, row) in v1.items() if row['label'] == 'benign'}
    benign_v2 = {key for key, (_, row) in v2.items() if row['label'] == 'benign'}
    require(benign_v1 == benign_v2 and len(benign_v1) == 1000 and
            all(v1[key][1]['sha256'] == v2[key][1]['sha256'] for key in benign_v1),
            'V1 and V2 benign core differ')
    counts = Counter()

    def diff():
        for key in sorted((v1.keys() | v2.keys()) - benign_v1):
            old_line, old = v1.get(key, ('', {}))
            new_line, new = v2.get(key, ('', {}))
            old_sha, new_sha = old.get('sha256', ''), new.get('sha256', '')
            if old and new:
                require(old_sha == new_sha, 'Shared malicious core identity has conflicting digests')
                membership, status = 'SHARED', 'SAME_RECORDED_DIGEST'
            else:
                membership, status = ('V1_ONLY' if old else 'V2_ONLY'), 'REPLACEMENT_HISTORY_UNKNOWN'
            counts[membership] += 1
            yield (*key, 'malicious', membership, old_line, old_sha, new_line, new_sha, status)

    write_csv(out / 'core_snapshot_diff.csv',
              'canonical_name package_version label snapshot_membership v1_original_manifest_line '
              'v1_original_sha256 v2_original_manifest_line v2_original_sha256 history_status', diff())
    require(counts == {'SHARED': 488, 'V1_ONLY': 12, 'V2_ONLY': 12}, 'Unexpected malicious core membership')
    return v1, v2, dict(counts)


def log_key_sets(repo, paths):
    evidence = []
    for path in paths:
        keys = set()
        for _, row in rows(repo / path):
            variant_path = PurePosixPath(row['adversarial_path']).parts
            group = next(part for part in variant_path if re.match(r'^[ls][0-9]+-', part))
            keys.add((scenario(group), tail(row['original_path']), variant_path[-3:]))
        require(len(keys) == 7000, f'Unexpected historical evaluation key count in {path}')
        evidence.append(keys)
    require(len(evidence) == 3, 'Expected three pinned prediction logs')
    return evidence


def build_pair_provenance(repo, out, manifests, v1_originals, v2_originals, references):
    v1 = {}
    v2 = {}
    for group, (path, _, _) in manifests.items():
        if group != 'original':
            v1[group] = {(identity(row), row['original_sha256']): (line, row) for line, row in rows(repo / path)}
            require(len(v1[group]) == 500, f'Unexpected V1 core size for {group}')
            v2[group] = dict(rows(repo / references['variant_manifests'][group]))
    history = log_key_sets(repo, references['historical_path_key_evidence'])
    record_counts = Counter()
    matched_count = Counter()
    audited_orphan_keys = set()
    missing_original_keys = set()
    evidence_rows = []
    decision_keys = set()

    for group, (p, sha, line) in sorted(manifests.items()):
        evidence_rows.append((f'manifest:{group}', 'V1_MANIFEST_PIN', group, '', '', '', '', p,
                              sha, line, '', '', '', '', '', '', '', '',
                              'V1_MANIFEST_FILE_SHA256_VERIFIED', '', '', '', ''))
    with (repo / PARENT / 'pair_eligibility.csv').open(encoding='utf-8', newline='') as src, \
         (out / 'pair_eligibility.csv').open('w', encoding='utf-8', newline='') as dst:
        reader = csv.DictReader(src)
        writer = csv.DictWriter(dst, fieldnames=reader.fieldnames, lineterminator='\n')
        writer.writeheader()
        for decision in reader:
            kind = decision['record_type']
            key = decision['canonical_name'], decision['package_version']
            group = decision['scenario_id']
            decision_id = decision['decision_id']
            require(decision_id not in decision_keys, 'Duplicate parent decision key')
            decision_keys.add(decision_id)
            record_counts[kind] += 1
            if decision['cohort'] == 'core' and kind == 'MISSING_VARIANT':
                require(key in v2_originals and key not in v1_originals and not decision['variant_artifact_sha256'],
                        'Missing slot lacks V2-only provenance')
                missing_original_keys.add((group, key))
            elif decision['cohort'] == 'core':
                v1_orig_line, v1_orig = v1_originals[key]
                v1_line, old = v1[group][(key, v1_orig['sha256'])]
                v2_line = int(decision['variant_manifest_line'])
                new = v2[group][v2_line]
                require(v1_orig['label'] == 'malicious' and identity(new) == key and new['source'] == 'core',
                        'V1/V2 variant identity or source mismatch')
                require(v1_orig['sha256'] == old['original_sha256'] == new['original_sha256'] ==
                        decision['claimed_original_sha256'], 'V1/V2 claimed original digest mismatch')
                require(old['artifact_sha256'] == new['artifact_sha256'] == decision['variant_artifact_sha256'],
                        'V1/V2 variant digest mismatch')
                require(old['status'] == new['status'] == decision['static_status'], 'Unexpected static status transition')
                require(tail(old['artifact_path']) == tail(new['relative_artifact_path']), 'Variant filename mismatch')
                log_key = (group, tail(v1_orig['relative_path']), tail(old['artifact_path']))
                require(all(log_key in log for log in history), 'V1 prediction log key absent')
                if kind == 'ORPHAN_VARIANT':
                    require(key not in v2_originals and old['status'] == 'STATIC_FAIL' and
                            decision['eligibility_status'] == 'QUARANTINED' and
                            not decision['original_artifact_sha256'], 'Unexpected orphan eligibility')
                    decision['provenance_scope'] = ARCHIVE_SCOPE
                    audited_orphan_keys.add((group, key))
                    original_status = 'NO_V2_ORIGINAL'
                else:
                    require(kind == 'MATCHED_PAIR' and key in v2_originals and old['status'] == 'OK' and
                            v2_originals[key][1]['sha256'] == v1_orig['sha256'] == decision['original_artifact_sha256'],
                            'Expected a current V2 original with the same digest')
                    original_status = 'V2_ORIGINAL_MATCHED'
                matched_count[kind] += 1
                p, manifest_sha, paper_line = manifests[group]
                evidence_rows.append((f'core:{decision_id}', 'CORE_VARIANT_DIGEST_MATCH', group,
                                      decision_id, *key, old['status'], p, manifest_sha, paper_line,
                                      v1_orig_line, v1_line, v2_line, v1_orig['sha256'], old['artifact_sha256'],
                                      new['original_sha256'], new['artifact_sha256'], original_status,
                                      ARCHIVE_SCOPE, len(history), 'V1_PATH_KEY_ONLY', '', ''))
            writer.writerow(decision)
    require(record_counts == {'MATCHED_PAIR': 48832, 'ORPHAN_VARIANT': 168, 'MISSING_VARIANT': 168},
            'Unexpected pair counts after inheritance')
    require(matched_count == {'MATCHED_PAIR': 6832, 'ORPHAN_VARIANT': 168} and len(evidence_rows) == 7015,
            'Unexpected V1/V2 digest evidence counts')
    require(len(audited_orphan_keys) == len(missing_original_keys) == 168, 'Unexpected distinct orphan/missing scope')
    write_csv(out / 'historical_provenance.csv',
              'evidence_id record_type scenario_id pair_decision_id canonical_name package_version static_status '
              'v1_manifest_path v1_manifest_sha256 paper_audit_line v1_original_manifest_line v1_manifest_line '
              'v2_variant_manifest_line v1_recorded_original_sha256 v1_recorded_variant_sha256 '
              'v2_variant_claimed_original_sha256 v2_recorded_variant_sha256 v2_original_status provenance_scope '
              'v1_log_key_matches runtime_evidence_scope runtime_original_sha256 runtime_variant_sha256', evidence_rows)
    return dict(matched_count)


def record_models(repo, feature_paths, old_schema):
    for source in feature_paths:
        with (repo / source).open(encoding='utf-8', newline='') as stream:
            header = next(csv.reader(stream))
        header_sha = sha256(json.dumps(header, ensure_ascii=False).encode()).hexdigest()
        require(len(header) == 142 and header[0] == 'Package Name' and header_sha == old_schema,
                f'Feature schema differs from r001 in {source}')
    models = []
    for path in MODELS:
        data = json.loads((repo / path).read_text(encoding='utf-8'))
        learner = data['learner']
        model_features = int(learner['learner_model_param']['num_feature'])
        require(model_features == 140 and not learner.get('feature_names'), f'Unexpected saved model inputs: {path}')
        models.append({'source': path.as_posix(), 'serialized_model_version': data['version'],
                       'num_model_inputs': model_features, 'feature_names_in_model': []})
    return models


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--lock', type=Path, help='Existing r002 source lock used during reconstruction')
    args = parser.parse_args()
    repo, out = args.repo.resolve(), args.output.resolve()
    require(not out.is_relative_to(repo / 'datasets') and not out.is_relative_to(repo / PARENT),
            'Output must be outside the dataset and r001')
    base = json.loads((repo / PARENT / 'release.json').read_text(encoding='utf-8'))
    report = json.loads((repo / PARENT / 'verification.json').read_text(encoding='utf-8'))
    base_files = sorted((*report['deliverable_sha256'], 'verification.json'))
    require(len(base_files) == 9 and base['release_id'] == 'adverpack-v2-dq01-dq02-r001', 'Unexpected parent release')
    references = base['source_references']
    manifests = find_v1_manifests(repo)
    require(set(manifests) - {'original'} == set(references['variant_manifests']), 'V1/V2 scenario mismatch')
    hashes = locked_inputs(repo, report, base_files, manifests)
    lock = ''.join(f'{sha}  {p.as_posix()}\n' for p, sha in hashes.items()).encode()
    if args.lock:
        require(lock == args.lock.read_bytes(), 'Source inputs differ from r002 lock')
    out.mkdir(parents=False, exist_ok=False)
    (out / 'sources.sha256').write_bytes(lock)
    v1, v2, core_counts = originals_for_diff(repo, out, manifests['original'][0], references['original_manifest'])
    historical_counts = build_pair_provenance(repo, out, manifests, v1, v2, references)
    for name in INHERITED_TABLES:
        shutil.copyfile(repo / PARENT / name, out / name)
    schema = base['numeric_comparison']['feature_schema_sha256']
    features = [*references['merged_features'].values(),
                *(p for p in hashes if p.parent == DATASET / 'features/raw')]
    require(len(features) == 48, 'Expected 15 merged and 33 raw feature files')
    models = record_models(repo, features, schema)
    issues = [
        ('DQ-01', 'RESOLVED_WITH_SCOPE', 'V2_LINEAGE_AND_STATIC_VALIDITY', 'ACCEPTED_WITH_SCOPE',
         'Digest tại thời điểm V1 chạy detector, hồ sơ thay 12 gói, manifest cặp gốc và bốn log sweep chưa xác minh.'),
        ('DQ-02', 'BLOCKED', '', 'NOT_MET',
         'Thiếu input artifact digest và extraction run, phiên bản extractor, môi trường lịch sử, '
         'cấu hình numeric precision và ánh xạ 141 cột CSV thành 140 đầu vào CrossLang.'),
    ]
    write_csv(out / 'issue_status.csv', 'issue_id status resolution_scope acceptance_status remaining_limitation', issues)
    references['v1_paper_audit_lock'] = PAPER_LOCK.as_posix()
    references['v1_recovered_manifests'] = {group: p.as_posix() for group, (p, _, _) in manifests.items()}
    references['crosslang_saved_models'] = [p.as_posix() for p in MODELS]
    base['parent_release_id'] = base['release_id']
    base['parent_release_path'] = PARENT.as_posix()
    base['parent_verification_sha256'] = hashes[PARENT / 'verification.json']
    base['release_id'] = 'adverpack-v2-dq01-dq02-r002'
    base['schema_version'] = '1.1.0'
    base['decision_rule_version'] = 'r002'
    base['source_lock_sha256'] = sha256(lock).hexdigest()
    base['source_file_count'] = len(hashes)
    base['snapshot_id_scope'] = 'Inherited V2 dataset metadata fingerprint from r001; r002 locks additional evidence separately.'
    base['historical_provenance'] = {
        'verified_v1_manifest_files': len(manifests),
        'historical_provenance_rows': 7015,
        'v1_v2_core_variant_digest_matches': sum(historical_counts.values()),
        'v1_v2_digest_matches_by_record_type': historical_counts,
        'core_snapshot_malicious_identity_counts': core_counts,
        'core_snapshot_benign_digest_matches': 1000,
        'runtime_digest_attestations_recovered': 0,
        'v1_log_evidence_scope': 'V1_PATH_KEY_ONLY',
        'historical_replacement_reason': 'UNKNOWN',
    }
    base['numeric_comparison']['scope'] = 'R001_AUDIT_TOLERANCE_ONLY'
    base['numeric_comparison']['historical_extraction_precision'] = None
    base['dq02_feature_provenance'] = {
        'status': 'BLOCKED',
        'feature_schema_sha256': schema,
        'feature_schema_fingerprint_scope': 'ordered header in 48 stored CSV files; 141 numeric columns',
        'historical_extractor_version': None,
        'historical_extraction_environment': None,
        'crosslang_input_column_mapping': None,
        'crosslang_saved_models': models,
    }
    base['issue_disposition'] = {issue: {'status': status, 'resolution_scope': scope or None}
                                 for issue, status, scope, _, _ in issues}
    (out / 'release.json').write_text(json.dumps(base, ensure_ascii=False, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    require(all(digest(repo / path) == sha for path, sha in hashes.items()), 'Source changed during r002 build')


if __name__ == '__main__':
    main()
```

</details>
