"""
@Author: jiojios
@Description: SSO 数据库核心模型定义 (SQLAlchemy ORM)
主要职责：
1. 定义底层数据库表的结构。
2. 配置表之间的关联关系（如主账号与子账号的外键关联）。
3. 维护账号生命周期字段（如状态、过期时间）。
"""

from sqlalchemy import Column, Integer, String, Boolean, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from database import Base

class User(Base):
    """
    主账号 (Tenant) 模型
    作为整个 SSO 系统的核心身份和计费/管理单元。
    支持角色划分 (admin/user) 以及生命周期管控 (status/expires_at)。
    """
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False) # 登录名
    email = Column(String, unique=True, index=True, nullable=False) # 邮箱（通常也可用作登录凭证或找回密码）
    hashed_password = Column(String, nullable=False) # 加密后的密码
    is_active = Column(Boolean, default=True) # 是否激活 (遗留字段，可与 status 结合使用)
    full_name = Column(String, nullable=True) # 用户真实姓名或昵称
    role = Column(String, default="user") # admin(超级管理员) 或 user(普通主账号)
    avatar_url = Column(String, nullable=True) # 头像链接
    # 账号状态：active(正常), frozen(冻结 - 无法登录), locked(锁定 - 密码错误过多), expired(过期 - 需续费)
    status = Column(String, default="active") 
    expires_at = Column(String, nullable=True) # 账号到期时间，格式 yyyy-MM-dd HH:mm:ss

class SubAccount(Base):
    """
    子账号 (Sub-User) 模型
    属于特定的主账号 (User)，继承主账号的系统权限，但有独立的登录凭证。
    适用于企业内部分配给员工使用的场景。
    """
    __tablename__ = "sub_accounts"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True) # 子账号登录名 (全局唯一，防止与主账号冲突)
    hashed_password = Column(String) # 子账号密码
    full_name = Column(String, nullable=True) # 子账号使用者姓名
    status = Column(String, default="active") # 子账号的状态，受主账号状态的级联影响
    expires_at = Column(String, nullable=True) # 子账号独立到期时间
    
    # 外键关联：绑定到主账号
    main_user_id = Column(Integer, ForeignKey("users.id")) 
    main_user = relationship("User") # ORM 关系映射，方便直接通过 sub_account.main_user 访问主账号对象
    created_at = Column(String) # 创建时间

class BlacklistedToken(Base):
    """
    Token 黑名单模型 (数据库降级方案)
    当 Redis 不可用时，用户登出或被踢下线产生的废弃 Token 将被存入此表。
    """
    __tablename__ = "blacklisted_tokens"
    
    id = Column(Integer, primary_key=True, index=True)
    token = Column(String, unique=True, index=True, nullable=False) # 废弃的 JWT
    blacklisted_at = Column(String, nullable=False) # 加入黑名单的时间

class Application(Base):
    """
    接入 SSO 的子系统 (Application) 模型
    定义了允许通过本 SSO 验证登录的外部业务系统。
    """
    __tablename__ = "applications"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True)  # 系统展示名称，如 "CRM系统"
    app_key = Column(String, unique=True, index=True) # 系统唯一标识，用于 API 调用验证，如 "crm_prod"
    app_secret = Column(String) # 分配给子系统后端的私钥，目前用于潜在的加密通信
    homepage_url = Column(String) # 子系统主页地址，SSO 验证通过后重定向的默认目标

class UserAppAccess(Base):
    """
    用户与子系统的权限关联模型 (中间表)
    多对多关系：一个用户可以访问多个系统，一个系统可以被多个用户访问。
    目前只控制到主账号粒度，子账号继承主账号权限。
    """
    __tablename__ = "user_app_access"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True) # 关联主账号 ID
    app_id = Column(Integer, ForeignKey("applications.id"), index=True) # 关联系统 ID

class ApplicationRequest(Base):
    """
    主账号权限申请流转记录模型
    记录主账号发起的“新应用注册”或“已有应用访问权限”请求。
    等待超级管理员审批。
    """
    __tablename__ = "application_requests"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True) # 发起申请的主账号 ID
    # 申请类型："NEW_APP" (注册一个全新的业务系统) 或 "ACCESS_EXISTING" (申请访问已经存在的系统)
    request_type = Column(String) 
    
    # 针对 NEW_APP 类型有效的字段
    app_name = Column(String, nullable=True) # 拟注册的系统名
    app_key = Column(String, nullable=True) # 拟注册的系统标识
    homepage_url = Column(String, nullable=True) # 拟注册的系统地址
    
    # 针对 ACCESS_EXISTING 类型有效的字段
    existing_app_id = Column(Integer, nullable=True) # 拟申请访问的目标系统 ID
    
    # 审批状态："PENDING"(待审批), "APPROVED"(已通过), "REJECTED"(已拒绝)
    status = Column(String, default="PENDING") 
    created_at = Column(String) # 申请发起时间
