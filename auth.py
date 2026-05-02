"""
@Author: jiojios
@Description: SSO 认证与安全核心模块
主要职责：
1. 密码学处理：提供基于 bcrypt 的单向哈希加密和验证。
2. JWT (JSON Web Token) 的生成与签名，用于分布式无状态认证。
3. JWT 的解码与验签，确保传入的 Token 未被篡改且在有效期内。
"""

import os
from datetime import datetime, timedelta
from typing import Optional
from jose import JWTError, jwt
from passlib.context import CryptContext
from dotenv import load_dotenv

load_dotenv()

# 从环境变量读取配置
# SECRET_KEY 是 JWT 签名的核心私钥，绝对不能泄漏，生产环境必须使用强随机字符串
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    raise ValueError("SECRET_KEY must be set in .env file")

# 使用的哈希算法，HS256 是 HMAC-SHA256 的简写，是对称加密
ALGORITHM = os.getenv("ALGORITHM", "HS256")

# Access Token 的默认过期时间 (分钟)，默认 1440 分钟 = 24 小时
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 1440))

# 创建密码上下文，指定使用 bcrypt 算法进行哈希
# deprecated="auto" 允许 passlib 自动处理过时的哈希格式
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def verify_password(plain_password, hashed_password):
    """
    验证明文密码是否匹配数据库中的哈希密码。
    使用 bcrypt 内部的机制对抗彩虹表和计时攻击。
    
    :param plain_password: 用户输入的明文密码
    :param hashed_password: 数据库中存储的密文
    :return: bool 是否匹配
    """
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    """
    对用户设置的明文密码进行单向哈希处理（加盐）。
    存入数据库的一定是这个函数的返回值，严禁存储明文。
    
    :param password: 明文密码
    :return: bcrypt 格式的哈希字符串
    """
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    """
    创建一个 JWT 访问令牌 (Access Token)。
    
    :param data: 要编码到 Token 载荷 (Payload) 中的数据，例如 {'sub': 'username', 'type': 'main'}
    :param expires_delta: 动态指定的过期时间差，如果不传则使用全局默认配置
    :return: 生成的 JWT 字符串
    """
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        
    # 'exp' 是 JWT 标准字段，表示过期时间 (Expiration Time)
    to_encode.update({"exp": expire})
    
    # 使用 SECRET_KEY 和指定的算法生成最终的 Token
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def decode_token(token: str):
    """
    解码并验证传入的 JWT 令牌。
    
    :param token: 前端传入的 JWT 字符串
    :return: dict (解码后的 Payload 字典) 或 None (如果 Token 无效、被篡改或已过期)
    """
    try:
        # jwt.decode 会自动校验签名是否匹配，以及 exp 是否过期
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        # 包括 ExpiredSignatureError (过期) 或 JWTClaimsError (篡改) 等都会在这里被捕获
        return None
