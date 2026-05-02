"""
@Author: jiojios
@Description: SSO 数据验证与序列化模块 (Pydantic Schemas)
主要职责：
1. 定义 API 请求的数据结构，FastAPI 会自动进行参数校验。
2. 定义 API 响应的数据结构，控制返回给前端的字段。
3. 作为 ORM 模型 (models.py) 和前端 JSON 数据之间的桥梁。
"""

from pydantic import BaseModel, EmailStr
from typing import Optional

# 基础用户模型，包含共有的字段
class UserBase(BaseModel):
    username: str
    email: EmailStr # 自动验证邮箱格式
    full_name: Optional[str] = None

# 用于接收前端“创建用户”或“登录”请求时的模型
# 继承自 UserBase，并增加了密码字段
class UserCreate(UserBase):
    password: str

# 用于将数据库 ORM 对象序列化为 JSON 返回给前端的模型
class User(UserBase):
    id: int
    is_active: bool

    # Pydantic V2 配置：允许模型从任意类的属性中提取数据（例如 SQLAlchemy ORM 对象）
    # 这相当于旧版的 orm_mode = True
    class Config:
        from_attributes = True

# Token 响应模型，用于登录成功后返回的 JSON 结构
class Token(BaseModel):
    access_token: str
    token_type: str

# Token 解析后内部传递的载荷数据结构
class TokenData(BaseModel):
    username: Optional[str] = None
