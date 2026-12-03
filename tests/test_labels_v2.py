"""Nhãn v2: đúng quyết định của thầy ngày 01/12/2026; các nhãn còn lại giữ nguyên như v1."""

from tracewise import srs

V1 = srs.load_labels(srs.LABELS_V1)
V2 = srs.load_labels(srs.LABELS_V2)
CHUA_DU = ["LAB-0005", "LAB-0006", "LAB-0017", "LAB-0018"]
GIU = ["LAB-0001", "LAB-0002", "LAB-0034"]


def test_v2_has_same_alerts_as_v1():
    assert V2.keys() == V1.keys()


def test_teacher_changed_to_not_enough_evidence():
    for a in CHUA_DU:
        assert V2[a]["du_can_cu"] is False and V2[a]["ma_attack"] is None
        assert V2[a]["ma_chap_nhan"] == [] and V2[a]["kich_ban"] == "khong_du"


def test_teacher_kept_labels():
    for a in GIU:
        assert V2[a]["ma_attack"] == V1[a]["ma_attack"] and V2[a]["du_can_cu"]
        assert V2[a]["trang_thai_ra_soat"] == "thay_duyet"


def test_other_labels_unchanged():
    for a in V1.keys() - set(CHUA_DU) - set(GIU):
        assert V2[a] == V1[a]
