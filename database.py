"""
@Author: jiojios
@Description: SSO 数据库连接与会话管理模块
主要职责：
1. 解析环境变量获取数据库连接字符串
2. 初始化 SQLAlchemy 引擎 (Engine)
3. 配置全局的声明式基类 (Base) 供 ORM 模型继承
4. 提供依赖注入函数 get_db() 用于 FastAPI 路由的会话管理
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from dotenv import load_dotenv

# 加载 .env 文件中的环境变量配置
load_dotenv()

# 从环境变量获取数据库连接字符串
# SQLite 示例: sqlite:///./sso_app.db (轻量级，开发测试使用)
# MySQL 示例: mysql+pymysql://user:password@localhost:3306/sso_db (生产环境推荐)
SQLALCHEMY_DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sso_app.db")

# 针对 SQLite 的特殊处理：
# FastAPI/Starlette 可能会在不同的线程中处理同一个请求，
# 如果使用 SQLite，默认会阻止多个线程共享同一个数据库连接。
# 这里将 check_same_thread 设为 False 以绕过此限制。
connect_args = {}
if SQLALCHEMY_DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

# 创建数据库引擎 (Engine)
# 它是 SQLAlchemy 与数据库通信的底层核心，负责维护连接池等。
engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args=connect_args
)

# 创建会话工厂 (SessionLocal)
# autocommit=False: 取消自动提交，我们需要在代码中显式调用 db.commit()，确保事务完整性
# autoflush=False: 取消自动刷新，只有在 commit 或显式 flush 时才将数据推送到数据库
# bind=engine: 绑定刚刚创建的引擎
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# 声明式基类
# 所有的数据表模型 (如 models.py 中的 User) 都必须继承这个 Base。
# 它负责建立类和数据表之间的映射关系。
Base = declarative_base()

# FastAPI 依赖项：获取数据库会话
# 每个请求都会通过这个函数获取一个独立的数据库连接 (Session)。
def get_db():
    """
    生成器函数：为每个 FastAPI 请求分配一个数据库 Session，
    并在请求结束时（无论是成功还是抛出异常）安全地关闭该 Session，防止连接泄露。
    """
    db = SessionLocal()
    try:
        # yield 将 db 实例交给请求处理函数使用
        yield db
    finally:
        # 请求处理完毕后，确保释放数据库连接
        db.close()
