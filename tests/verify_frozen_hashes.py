"""
Authoritative Frozen Artifact Verification Script
Verifies SHA-256 hashes and file sizes for all 20 canonical frozen artifacts
originating from Phase 6.3B.1 and Phase 6.3B.2.
"""

import hashlib
import os
import sys

# Authoritative Manifest from docs/PHASE_6_3B_2_UPLOAD_LIMIT_REPORT.md
EXPECTED_MANIFEST = [
    {
        "id": 1,
        "desc": "Detection Model",
        "path": "models/saved_models/detection/detection_random_forest.joblib",
        "expected_size": 75306145,
        "expected_hash": "6dc0c53c6d76d84db87a8be69d88b166df86e1442c7d1bdb6c0f63ef7901bda2"
    },
    {
        "id": 2,
        "desc": "Detection Manifest",
        "path": "models/saved_models/detection/detection_features.json",
        "expected_size": 2016,
        "expected_hash": "d05f4af4bd26f720f04e282d4df4a167e0d593f7d2d9c67f0b573ef3d66d833f"
    },
    {
        "id": 3,
        "desc": "Detection Label Encoder",
        "path": "models/saved_models/detection/detection_label_encoder.joblib",
        "expected_size": 699,
        "expected_hash": "32a03f904a625ba0639cb7a1e6c9d5f69d15ab5c99cc4f7e067d5543ae01e0ed"
    },
    {
        "id": 4,
        "desc": "Detection Imputer (Canonical)",
        "path": "models/saved_models/detection/detection_imputer.joblib",
        "expected_size": 2615,
        "expected_hash": "1c16ac3437d1526fb6dc0d63f28f372c108c75b9456d9976e4326547add8a2dc"
    },
    {
        "id": 5,
        "desc": "Detection Imputer (Root Copy)",
        "path": "models/saved_models/detection_imputer.joblib",
        "expected_size": 2615,
        "expected_hash": "1c16ac3437d1526fb6dc0d63f28f372c108c75b9456d9976e4326547add8a2dc"
    },
    {
        "id": 6,
        "desc": "Detection Metadata",
        "path": "models/saved_models/detection/detection_model_metadata.json",
        "expected_size": 24175,
        "expected_hash": "044ed80a98a1b85b2e9bd65a7fd5fc09a898d71dccd10a142c91439cf5cbffd1"
    },
    {
        "id": 7,
        "desc": "Forecasting Model",
        "path": "models/saved_models/forecasting/random_forest_balanced.joblib",
        "expected_size": 1599673,
        "expected_hash": "8132cc0b3ed4c7dc865d661ffd76ec18892a07e3dd67819ca8724c9702a8b049"
    },
    {
        "id": 8,
        "desc": "Forecasting Best Model Copy",
        "path": "models/saved_models/forecasting/best_forecasting_model.joblib",
        "expected_size": 1599673,
        "expected_hash": "8132cc0b3ed4c7dc865d661ffd76ec18892a07e3dd67819ca8724c9702a8b049"
    },
    {
        "id": 9,
        "desc": "Forecasting Metadata",
        "path": "models/saved_models/forecasting/forecasting_model_metadata.json",
        "expected_size": 4389,
        "expected_hash": "8a83f7405e5c85cb4620a1404281b7ff0a74957b16cb0751ea339a34f1d8a693"
    },
    {
        "id": 10,
        "desc": "Forecasting Test Evaluation",
        "path": "models/saved_models/forecasting/final_test_evaluation.json",
        "expected_size": 5919,
        "expected_hash": "4ab87e03ea9c0b2dc0da89b056a3d70c2cd112e86fde499b83bfc5856798b486"
    },
    {
        "id": 11,
        "desc": "Forecasting X_train",
        "path": "data/processed/forecasting/X_train.csv",
        "expected_size": 368839,
        "expected_hash": "d0dc869fae2e99989adaa9a5a65974e8894661949aa03a4c011e34c0d4d0c91d"
    },
    {
        "id": 12,
        "desc": "Forecasting y_train",
        "path": "data/processed/forecasting/y_train.csv",
        "expected_size": 15858,
        "expected_hash": "1210493a2c8697ff0f2328941d4bf89bd54bc864651358c959be1ec5983fedb0"
    },
    {
        "id": 13,
        "desc": "Forecasting X_validation",
        "path": "data/processed/forecasting/X_validation.csv",
        "expected_size": 120333,
        "expected_hash": "8eeb90b62893dc231b1f4147429603bd5aca3bba541062111fc6c9b647683cd2"
    },
    {
        "id": 14,
        "desc": "Forecasting y_validation",
        "path": "data/processed/forecasting/y_validation.csv",
        "expected_size": 6072,
        "expected_hash": "7c97026537f95af836afe9202aabc9dbb0137f3db597ad88bfb1300a39a4d32c"
    },
    {
        "id": 15,
        "desc": "Forecasting X_test",
        "path": "data/processed/forecasting/X_test.csv",
        "expected_size": 118827,
        "expected_hash": "213914ec75a10516f469c1e3f998d9afcb480279daa52458340c48ae6f2647c6"
    },
    {
        "id": 16,
        "desc": "Forecasting y_test",
        "path": "data/processed/forecasting/y_test.csv",
        "expected_size": 4315,
        "expected_hash": "ac2353b6ff6645fc379e36ca5d6fafc4812d28c3873cb73b79e1156820c6d298"
    },
    {
        "id": 17,
        "desc": "Detection X_train",
        "path": "data/processed/detection/X_train.csv",
        "expected_size": 844825239,
        "expected_hash": "2f2870191f0fe31c8750289d94237fe86b4bf6ce978a7912748dea474ec77e81"
    },
    {
        "id": 18,
        "desc": "Detection y_train",
        "path": "data/processed/detection/y_train.csv",
        "expected_size": 20648621,
        "expected_hash": "76ed16f004a6873dd1b3a6db2e53b889c488f70132be259839c0ecef747d3876"
    },
    {
        "id": 19,
        "desc": "Detection X_test",
        "path": "data/processed/detection/X_test.csv",
        "expected_size": 211332388,
        "expected_hash": "17191971df7fba09a67f4122ed48045e419fd3fa9f38499457371bf22163e9e0"
    },
    {
        "id": 20,
        "desc": "Detection y_test",
        "path": "data/processed/detection/y_test.csv",
        "expected_size": 5162173,
        "expected_hash": "5b9c269201e2816932fdd098df7287c912701ced90ebc7a0f7b6aed065086f4b"
    }
]


def calculate_sha256(filepath: str) -> str:
    """Computes SHA-256 hash in 64 KiB chunks."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_all_artifacts():
    print(f"{'#':<3} | {'Artifact Description':<30} | {'Status':<6} | {'Size Match':<10} | {'Actual Hash'}")
    print("-" * 125)

    all_passed = True
    results = []

    for item in EXPECTED_MANIFEST:
        rel_path = item["path"]
        if not os.path.exists(rel_path):
            print(f"{item['id']:<3} | {item['desc']:<30} | MISSING | N/A        | File not found: {rel_path}")
            all_passed = False
            results.append((item, False, "MISSING", "N/A"))
            continue

        actual_size = os.path.getsize(rel_path)
        actual_hash = calculate_sha256(rel_path)

        size_ok = (actual_size == item["expected_size"])
        hash_ok = (actual_hash == item["expected_hash"])

        if size_ok and hash_ok:
            status = "PASS"
        else:
            status = "FAIL"
            all_passed = False

        size_str = f"{actual_size}/{item['expected_size']}"
        print(f"{item['id']:<3} | {item['desc']:<30} | {status:<6} | {str(size_ok):<10} | {actual_hash}")
        results.append((item, status == "PASS", actual_hash, actual_size))

    print("-" * 125)
    if all_passed:
        print(f"VERIFICATION SUCCESSFUL: All {len(EXPECTED_MANIFEST)}/20 frozen artifacts are 100% byte-identical.")
    else:
        print("VERIFICATION FAILED: One or more artifacts do not match the expected hash or size.")

    return all_passed, results


if __name__ == "__main__":
    success, _ = verify_all_artifacts()
    sys.exit(0 if success else 1)
