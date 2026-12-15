"""Khuôn dữ liệu gửi LÊN API (Pydantic): cảnh báo dán vào, hàng đợi phân tích, địa chỉ mô hình cần kiểm, nhãn người phân tích."""

import hashlib
import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALERT_ID = r"^[A-Za-z0-9._:-]{1,64}$"
MAX_JOB_ALERTS = (
    100  # trần an toàn của một hàng đợi; giao diện có giới hạn riêng (MAX_ALERTS)
)


class RuleIn(BaseModel):
    """Phần rule của cảnh báo Wazuh. Trường khác (mitre, firedtimes...) được bỏ qua."""

    model_config = ConfigDict(extra="ignore")
    id: str = Field(min_length=1, max_length=64)
    level: int = Field(ge=0, le=16)
    description: str = Field(min_length=1, max_length=500)
    groups: list[str] = Field(default=[], max_length=20)

    @field_validator("id", mode="before")
    @classmethod
    def id_as_text(cls, v):
        return str(v) if isinstance(v, int) else v  # Wazuh có lúc ghi id là số


class AgentIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str | None = Field(default=None, max_length=32)
    name: str = Field(min_length=1, max_length=128)


class AlertIn(BaseModel):
    """Một cảnh báo Wazuh dán hoặc kéo thả vào giao diện (IF-01).

    Chỉ giữ các trường TraceWise dùng; trường lạ của Wazuh (manager, decoder, location...) bị bỏ qua.
    Không có id thì dùng mã băm nội dung làm mã cảnh báo (FR-01).
    """

    model_config = ConfigDict(extra="ignore")
    id: str | None = Field(default=None, pattern=ALERT_ID)
    timestamp: str | None = Field(default=None, max_length=64)
    rule: RuleIn
    agent: AgentIn
    full_log: str = Field(min_length=1, max_length=20_000)
    data: dict[str, Any] = Field(default={}, max_length=50)

    def to_alert(self) -> dict:
        alert = self.model_dump(exclude_none=True)
        alert["data"] = {
            k: v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
            for k, v in self.data.items()
        }
        if not alert["data"]:
            del alert["data"]
        if not self.id:
            content = json.dumps(alert, ensure_ascii=False, sort_keys=True)
            alert["id"] = "UP-" + hashlib.sha256(content.encode()).hexdigest()[:12]
        return alert


class JobIn(BaseModel):
    """Một hàng đợi phân tích: HOẶC mã cảnh báo lab (alert_ids), HOẶC cảnh báo dán vào (alerts)."""

    model_config = ConfigDict(extra="forbid")
    alert_ids: list[str] = Field(
        default=[], max_length=MAX_JOB_ALERTS, examples=[["LAB-0003"]]
    )
    alerts: list[AlertIn] = Field(default=[], max_length=MAX_JOB_ALERTS)

    @model_validator(mode="after")
    def exactly_one_source(self):
        if bool(self.alert_ids) == bool(self.alerts):
            raise ValueError(
                "Gửi đúng một trong hai: alert_ids hoặc alerts (không rỗng)"
            )
        return self


class AddressIn(BaseModel):
    """Địa chỉ mô hình người dùng gõ ở màn Cài đặt để kiểm (FR-07). Không lưu, không gọi tới."""

    model_config = ConfigDict(extra="forbid")
    base_url: str = Field(min_length=1, max_length=300)
    model: str = Field(default="", max_length=100)


class LabelIn(BaseModel):
    """Nhãn người phân tích gửi lên (FR-05). Cùng khuôn với nhãn của thầy: du_can_cu, ma_attack, ghi_chu.

    tom_tat, bang_chung: chỉ gửi khi người phân tích sửa hai trường này; bỏ trống = giữ bản của mô hình.
    """

    model_config = ConfigDict(extra="forbid")
    nguoi_luu: str = Field(
        pattern=r"^[a-z0-9._-]{2,32}$", examples=["bang"]
    )  # mã người lưu (FR-08)
    du_can_cu: bool
    ma_attack: list[str] = Field(default=[], max_length=3, examples=[["T1003.001"]])
    ghi_chu: str = Field(default="", max_length=1000)
    tom_tat: str | None = Field(default=None, max_length=3000)
    bang_chung: list[str] | None = Field(default=None, max_length=10, examples=[["E3"]])

    @model_validator(mode="after")
    def codes_match_flag(self):
        self.ma_attack = list(dict.fromkeys(c.strip().upper() for c in self.ma_attack))
        if self.du_can_cu != bool(self.ma_attack):
            raise ValueError(
                "du_can_cu = true thì phải có ít nhất 1 mã; false thì ma_attack rỗng"
            )
        if self.tom_tat is not None:
            self.tom_tat = self.tom_tat.strip()
            if not self.tom_tat:
                raise ValueError(
                    "tom_tat không được trống; muốn giữ bản của mô hình thì bỏ trường này"
                )
        if self.bang_chung is not None:
            self.bang_chung = list(
                dict.fromkeys(e.strip().upper() for e in self.bang_chung)
            )
        return self
