"""
@Author: jiojios
@Description: SSO 统一身份认证中心入口程序
"""
import os
import secrets
import logging
from datetime import datetime
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException, Request, Form, Response, Body
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from typing import Optional

import redis
import models, schemas, auth, database
from database import engine, get_db

# 初始化数据库
models.Base.metadata.create_all(bind=engine)

from contextlib import asynccontextmanager

# 初始化默认应用
def init_default_app(db: Session):
    app = db.query(models.Application).filter(models.Application.app_key == "demo_app").first()
    if not app:
        new_app = models.Application(
            name="示例演示系统",
            app_key="demo_app",
            app_secret="demo_secret_key_123",
            homepage_url="http://localhost:8002"
        )
        db.add(new_app)
        db.commit()

@asynccontextmanager
async def lifespan(app: FastAPI):
    # 启动时：初始化数据库和默认用户/应用
    db = database.SessionLocal()
    init_default_user(db)
    init_default_app(db)
    db.close()
    yield
    # 关闭时逻辑可以在这里扩展

# 配置日志
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("SSO")

# 初始化 Redis 客户端
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
redis_client = None
if os.getenv("REDIS_ENABLED", "false").lower() == "true":
    try:
        redis_client = redis.from_url(REDIS_URL, decode_responses=True)
        # 测试连接
        redis_client.ping()
        logger.info("✅ Redis 已成功连接，黑名单将优先使用缓存。")
    except Exception as e:
        logger.warning(f"⚠️ Redis 连接失败，将使用数据库作为备选黑名单: {e}")
        redis_client = None

app = FastAPI(title="SSO Identity Provider", lifespan=lifespan)

# 配置 CORS 跨域（生产环境应指定具体的子系统域名）
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # 允许所有域名，对接完成后建议限制为特定的子系统域名
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 从环境变量加载重定向白名单
ALLOWED_DOMAINS = os.getenv("ALLOWED_REDIRECT_DOMAINS", "127.0.0.1,localhost").split(",")

def is_safe_url(url: str):
    """重定向安全校验"""
    if not url or url.startswith("/"): return True
    from urllib.parse import urlparse
    parsed = urlparse(url)
    return parsed.netloc in ALLOWED_DOMAINS or not parsed.netloc

# 挂载静态文件和模板
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

# 模拟一个默认用户（如果数据库为空）
def init_default_user(db: Session):
    user = db.query(models.User).filter(models.User.username == "admin").first()
    if not user:
        new_user = models.User(
            username="admin",
            email="admin@example.com",
            full_name="超级管理员",
            hashed_password=auth.get_password_hash("admin123"),
            role="admin" # 明确赋予管理员角色
        )
        db.add(new_user)
        db.commit()


@app.get("/", response_class=HTMLResponse)
async def home_redirect(request: Request, db: Session = Depends(get_db)):
    """
    【核心路由分发中枢】
    此路由不负责具体的页面渲染，而是作为所有登录成功后的默认跳转点。
    主要职责：
    1. 解析 Token 中的 'type' (main/sub)。
    2. 判断当前用户是主账号还是子账号，分别查询对应的实体。
    3. 如果是管理员 (admin)，则将其拦截并强制重定向到 /admin/users。
    4. 收集当前用户（包括其继承的主账号）的资源、权限和应用列表，渲染给 dashboard.html。
    """
    sso_token = request.cookies.get("sso_token")
    if not sso_token:
        return RedirectResponse(url="/login")
    
    payload = auth.decode_token(sso_token)
    if not payload or 'sub' not in payload:
        return RedirectResponse(url="/login")
    
    username = payload['sub']
    acc_type = payload.get("type", "main")
    
    # 查找账号实体
    main_user = None
    target_account = None # 实际登录的账号（可能是主，可能是子）
    
    if acc_type == "sub":
        sub = db.query(models.SubAccount).filter(models.SubAccount.username == username).first()
        if not sub: return RedirectResponse(url="/login")
        target_account = sub
        main_user = db.query(models.User).filter(models.User.id == sub.main_user_id).first()
    else:
        main_user = db.query(models.User).filter(models.User.username == username).first()
        target_account = main_user

    if not main_user:
        return RedirectResponse(url="/login")
    
    # 管理员去管理后台
    if main_user.role == "admin":
        return RedirectResponse(url="/admin/users")
    
    # 如果是主账号登录，查询其名下所有子账号（子账号登录则不展示此列表）
    sub_accounts = []
    if acc_type == "main":
        sub_accounts = db.query(models.SubAccount).filter(models.SubAccount.main_user_id == main_user.id).all()
    
    # 获取该主账号（及继承的子账号）所拥有的应用权限
    user_apps_ids = db.query(models.UserAppAccess.app_id).filter(models.UserAppAccess.user_id == main_user.id).all()
    user_apps_ids = [r[0] for r in user_apps_ids]
    user_apps = db.query(models.Application).filter(models.Application.id.in_(user_apps_ids)).all() if user_apps_ids else []
    
    all_apps = db.query(models.Application).all()
    my_requests = db.query(models.ApplicationRequest).filter(models.ApplicationRequest.user_id == main_user.id).all()
    
    return templates.TemplateResponse("dashboard.html", {
        "request": request, 
        "user": target_account, # 页面展示当前登录账号信息
        "main_user": main_user, # 权限参考的主账号
        "sub_accounts": sub_accounts,
        "user_apps": user_apps,
        "all_apps": all_apps,
        "my_requests": my_requests,
        "acc_type": acc_type
    })

# --- 申请接口 ---

@app.post("/apply/new-app")
async def apply_new_app(
    request: Request,
    app_name: str = Form(...),
    app_key: str = Form(...),
    homepage_url: str = Form(...),
    db: Session = Depends(get_db)
):
    sso_token = request.cookies.get("sso_token")
    payload = auth.decode_token(sso_token)
    acc_type = payload.get("type", "main")
    if acc_type == "sub":
        return templates.TemplateResponse("error.html", {"request": request, "message": "子账号无权发起新系统接入申请"})
        
    user = db.query(models.User).filter(models.User.username == payload['sub']).first()
    
    # 【加固】查重逻辑
    # 1. 检查应用表是否已存在
    existing_app = db.query(models.Application).filter(
        (models.Application.name == app_name) | (models.Application.app_key == app_key)
    ).first()
    if existing_app:
        return templates.TemplateResponse("error.html", {"request": request, "message": f"申请失败：系统标识 '{app_name}' 或 Key '{app_key}' 已经正式注册，请直接申请该系统的访问权限。"})
    
    # 2. 检查是否有正在审批中的相同申请
    existing_req = db.query(models.ApplicationRequest).filter(
        models.ApplicationRequest.status == "PENDING",
        (models.ApplicationRequest.app_name == app_name) | (models.ApplicationRequest.app_key == app_key)
    ).first()
    if existing_req:
        return templates.TemplateResponse("error.html", {"request": request, "message": f"申请失败：系统 '{app_name}' 的注册申请已在审批中，请勿重复提交。"})

    new_req = models.ApplicationRequest(
        user_id=user.id,
        request_type="NEW_APP",
        app_name=app_name,
        app_key=app_key,
        homepage_url=homepage_url,
        created_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    db.add(new_req)
    db.commit()
    return RedirectResponse(url="/", status_code=303)

@app.post("/apply/access")
async def apply_access(
    request: Request,
    app_id: int = Form(...),
    db: Session = Depends(get_db)
):
    sso_token = request.cookies.get("sso_token")
    payload = auth.decode_token(sso_token)
    acc_type = payload.get("type", "main")
    if acc_type == "sub":
        return templates.TemplateResponse("error.html", {"request": request, "message": "子账号无权申请系统访问权限"})

    user = db.query(models.User).filter(models.User.username == payload['sub']).first()
    
    # 【加固】检查是否已有相同系统且状态为 PENDING 的申请
    exists = db.query(models.ApplicationRequest).filter(
        models.ApplicationRequest.user_id == user.id,
        models.ApplicationRequest.existing_app_id == app_id,
        models.ApplicationRequest.status == "PENDING"
    ).first()
    
    if exists:
        return templates.TemplateResponse("error.html", {
            "request": request,
            "message": "申请失败：您对该系统的权限申请已在审批中，请勿重复提交。"
        })

    new_req = models.ApplicationRequest(
        user_id=user.id,
        request_type="ACCESS_EXISTING",
        existing_app_id=app_id,
        created_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    db.add(new_req)
    db.commit()
    return RedirectResponse(url="/", status_code=303)

@app.post("/apply/revoke")
async def revoke_application(
    request: Request,
    req_id: int = Form(...),
    db: Session = Depends(get_db)
):
    """主账号撤回处于待审批状态的申请"""
    sso_token = request.cookies.get("sso_token")
    payload = auth.decode_token(sso_token)
    if not payload:
        return RedirectResponse(url="/login")
        
    user = db.query(models.User).filter(models.User.username == payload['sub']).first()
    if not user:
        return RedirectResponse(url="/login")
        
    req_record = db.query(models.ApplicationRequest).filter(
        models.ApplicationRequest.id == req_id,
        models.ApplicationRequest.user_id == user.id,
        models.ApplicationRequest.status == "PENDING"
    ).first()
    
    if req_record:
        db.delete(req_record)
        db.commit()
        logger.info(f"主账号 {user.username} 撤回了申请单 ID: {req_id}")
        
    return RedirectResponse(url="/", status_code=303)

# --- 子账号管理接口 (主账号操作) ---

@app.post("/sub-accounts/create")
async def create_sub_account(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(None),
    db: Session = Depends(get_db)
):
    sso_token = request.cookies.get("sso_token")
    payload = auth.decode_token(sso_token)
    if not payload or payload.get("type") != "main":
        return RedirectResponse(url="/login", status_code=303)
    
    main_user = db.query(models.User).filter(models.User.username == payload['sub']).first()
    
    # 检查重名
    exists = db.query(models.SubAccount).filter(models.SubAccount.username == username).first()
    if exists or db.query(models.User).filter(models.User.username == username).first():
        return templates.TemplateResponse("error.html", {"request": request, "message": "用户名已存在"})

    new_sub = models.SubAccount(
        username=username,
        hashed_password=auth.get_password_hash(password),
        full_name=full_name,
        main_user_id=main_user.id,
        created_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    db.add(new_sub)
    db.commit()
    return RedirectResponse(url="/", status_code=303)

@app.post("/sub-accounts/update-status")
async def update_sub_status(
    request: Request,
    sub_id: int = Form(...),
    status_val: str = Form(...),
    db: Session = Depends(get_db)
):
    """更新子账号状态 (支持主账号和管理员操作)"""
    sso_token = request.cookies.get("sso_token")
    payload = auth.decode_token(sso_token)
    current_user_name = payload['sub']
    acc_type = payload.get("type", "main")
    
    sub = db.query(models.SubAccount).filter(models.SubAccount.id == sub_id).first()
    if not sub: return RedirectResponse(url="/", status_code=303)

    # 权限校验：必须是所属主账号，或者是管理员
    can_manage = False
    if acc_type == "main":
        main_user = db.query(models.User).filter(models.User.username == current_user_name).first()
        if main_user and sub.main_user_id == main_user.id:
            can_manage = True
    
    # 管理员兜底权限
    admin_user = db.query(models.User).filter(models.User.username == current_user_name, models.User.role == "admin").first()
    if admin_user: can_manage = True

    if can_manage:
        sub.status = status_val
        db.commit()
    
    return RedirectResponse(url="/admin/users" if admin_user else "/", status_code=303)

@app.post("/sub-accounts/delete")
async def delete_sub_account(
    request: Request,
    sub_id: int = Form(...),
    db: Session = Depends(get_db)
):
    """删除子账号 (支持主账号和管理员操作)"""
    sso_token = request.cookies.get("sso_token")
    payload = auth.decode_token(sso_token)
    current_user_name = payload['sub']
    
    sub = db.query(models.SubAccount).filter(models.SubAccount.id == sub_id).first()
    if not sub: return RedirectResponse(url="/", status_code=303)

    # 权限校验
    can_manage = False
    admin_user = db.query(models.User).filter(models.User.username == current_user_name, models.User.role == "admin").first()
    if admin_user:
        can_manage = True
    else:
        main_user = db.query(models.User).filter(models.User.username == current_user_name).first()
        if main_user and sub.main_user_id == main_user.id:
            can_manage = True

    if can_manage:
        db.delete(sub)
        db.commit()
    
    return RedirectResponse(url="/admin/users" if admin_user else "/", status_code=303)

@app.post("/api/verify")
async def verify_token(payload: dict = Body(...), db: Session = Depends(get_db)):
    """
    【子系统实时鉴权核验防线 (API Verify)】
    供所有接入本 SSO 的外部子系统后端 (如 CRM Server) 调用。
    每次用户在子系统触发鉴权时，子系统后端将携带 Token 和自身凭证请求此接口。
    
    安全防御体系：
    1. 子系统身份验证：核对 app_key 和 app_secret，防止非法接入。
    2. 黑名单拦截：先过 Redis 内存，再降级查 DB，秒级拦截已被登出或强制踢下线的 Token。
    3. 状态机穿透核查：虽然 JWT 是无状态的，但此接口强制查库，拦截状态变成冻结/过期的账号。
    4. 权限隔离屏障：实时验证子账号归属的主账号是否被撤销了该子系统的访问权限。
    """
    token = payload.get("token")
    app_key = payload.get("app_key")
    app_secret = payload.get("app_secret")
    
    if not token or not app_key or not app_secret:
        raise HTTPException(status_code=400, detail="Missing token, app_key or app_secret")
    
    # 1. 第一步：验证子系统身份
    app_record = db.query(models.Application).filter(models.Application.app_key == app_key).first()
    if not app_record or app_record.app_secret != app_secret:
        logger.warning(f"非法子系统访问尝试! app_key: {app_key}")
        raise HTTPException(status_code=401, detail="Invalid application credentials")

    # 2. 第二步：检查 Token 是否在黑名单
    if redis_client:
        if redis_client.get(f"blacklist:{token}"):
            raise HTTPException(status_code=401, detail="Token has been revoked (cache)")
    
    blacklisted = db.query(models.BlacklistedToken).filter(models.BlacklistedToken.token == token).first()
    if blacklisted:
        raise HTTPException(status_code=401, detail="Token has been revoked (db)")

    # 3. 第三步：解码并验证 Token 内容
    data = auth.decode_token(token)
    if not data:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    
    username = data.get("sub")
    acc_type = data.get("type", "main")
    
    # 4. 第四步：【新增】实时检查账号状态（防止冻结后仍能访问）
    main_user = None
    target_account = None
    
    if acc_type == "sub":
        sub = db.query(models.SubAccount).filter(models.SubAccount.username == username).first()
        if not sub: raise HTTPException(status_code=401, detail="Sub-account no longer exists")
        target_account = sub
        
        # 校验子账号自身状态
        ok, msg = check_account_status(sub, None)
        if not ok: raise HTTPException(status_code=403, detail=msg)
        
        # 穿透校验主账号状态
        main_user = db.query(models.User).filter(models.User.id == sub.main_user_id).first()
        if not main_user: raise HTTPException(status_code=401, detail="Main account linked has been deleted")
        ok, msg = check_account_status(main_user, None)
        if not ok: raise HTTPException(status_code=403, detail=f"主账号状态异常: {msg}")
    else:
        user = db.query(models.User).filter(models.User.username == username).first()
        if not user: raise HTTPException(status_code=401, detail="User no longer exists")
        target_account = user
        main_user = user
        ok, msg = check_account_status(user, None)
        if not ok: raise HTTPException(status_code=403, detail=msg)
        
    # 5. 第五步：实时核验子系统访问权限（检查 UserAppAccess）
    if main_user.role != "admin": # 管理员豁免
        access = db.query(models.UserAppAccess).filter(
            models.UserAppAccess.user_id == main_user.id,
            models.UserAppAccess.app_id == app_record.id
        ).first()
        if not access:
            logger.warning(f"检测到权限逃逸尝试! 用户 {username} 已失去对应用 {app_key} 的授权")
            raise HTTPException(status_code=403, detail="主账号已失去该系统访问权限")

    return {
        "valid": True,
        "user": username,
        "type": acc_type,
        "full_name": target_account.full_name,
        "main_username": main_user.username
    }

@app.get("/docs/sso", response_class=HTMLResponse)
async def sso_docs(request: Request):
    """展示 SSO 集成指南 HTML 页面"""
    return templates.TemplateResponse("docs.html", {"request": request})

@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})

@app.post("/register")
async def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    existing_user = db.query(models.User).filter(
        (models.User.username == username) | (models.User.email == email)
    ).first()
    if existing_user:
        return templates.TemplateResponse("register.html", {
            "request": request, 
            "error": "用户名或邮箱已存在"
        })
    
    new_user = models.User(
        username=username,
        email=email,
        hashed_password=auth.get_password_hash(password)
    )
    db.add(new_user)
    db.commit()
    logger.info(f"新用户注册: {username}")
    return RedirectResponse(url="/login", status_code=303)

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, redirect_uri: Optional[str] = "/", app_key: Optional[str] = None):
    # 安全检查
    if not is_safe_url(redirect_uri):
        raise HTTPException(status_code=400, detail="Invalid redirect_uri")
    
    # 检查是否已经通过 Cookie 登录
    sso_token = request.cookies.get("sso_token")
    if sso_token:
        payload = auth.decode_token(sso_token)
        if payload:
            # 如果提供了 app_key，即使有 Cookie 也要验证该应用权限
            if app_key:
                db = database.SessionLocal()
                user = db.query(models.User).filter(models.User.username == payload['sub']).first()
                app_record = db.query(models.Application).filter(models.Application.app_key == app_key).first()
                if user and app_record:
                    access = db.query(models.UserAppAccess).filter(
                        models.UserAppAccess.user_id == user.id,
                        models.UserAppAccess.app_id == app_record.id
                    ).first()
                    if not access and user.role != "admin":
                        return templates.TemplateResponse("error.html", {
                            "request": request, 
                            "message": f"您没有权限访问系统: {app_record.name}"
                        })
                db.close()
            
            # 验证通过，重定向回子系统
            sep = "&" if "?" in redirect_uri else "?"
            return RedirectResponse(url=f"{redirect_uri}{sep}token={sso_token}")
    
    return templates.TemplateResponse("login.html", {"request": request, "redirect_uri": redirect_uri, "app_key": app_key})

# --- 账号状态校验逻辑 ---
def check_account_status(account, request: Request):
    """
    【核心状态机校验机制】
    对传入的账号实例 (可能是主账号或子账号) 进行生命周期检查。
    作为整个鉴权流程 (登录、接口调用) 的必经之路，防止失效账号进入系统。
    
    :param account: ORM 账号实例
    :param request: FastAPI Request 对象 (用于上下文，若有需要)
    :return: (is_valid: bool, error_message: str)
    """
    if not account:
        return True, ""
    
    # 检查过期
    if hasattr(account, 'expires_at') and account.expires_at:
        try:
            exp_time = datetime.strptime(account.expires_at, "%Y-%m-%d %H:%M:%S")
            if datetime.now() > exp_time:
                return False, "账号已过期，请联系管理员续费"
        except:
            pass

    if hasattr(account, 'status'):
        if account.status == "frozen":
            return False, "账号已被冻结，请联系管理员"
        if account.status == "locked":
            return False, "账号已被锁定，请修改密码或联系管理员"
        if account.status == "expired":
            return False, "订阅已到期"
    
    return True, ""

@app.post("/login")
async def login(
    response: Response,
    username: str = Form(...),
    password: str = Form(...),
    redirect_uri: str = "/",
    app_key: Optional[str] = Form(None),
    db: Session = Depends(get_db)
):
    # 1. 识别账号类型
    user = db.query(models.User).filter(models.User.username == username).first()
    is_sub = False
    target_account = user
    main_user = user

    if not user:
        # 尝试子账号
        sub = db.query(models.SubAccount).filter(models.SubAccount.username == username).first()
        if sub:
            is_sub = True
            target_account = sub
            main_user = db.query(models.User).filter(models.User.id == sub.main_user_id).first()
            if not main_user:
                return templates.TemplateResponse("login.html", {"request": {}, "error": "关联的主账号已失效", "redirect_uri": redirect_uri, "app_key": app_key})
    
    # 2. 验证密码
    if not target_account or not auth.verify_password(password, target_account.hashed_password):
        return templates.TemplateResponse("login.html", {"request": {}, "error": "用户名或密码错误", "redirect_uri": redirect_uri, "app_key": app_key})

    # 3. 校验状态
    # 优先校验主账号
    ok, msg = check_account_status(main_user, None)
    if not ok: return templates.TemplateResponse("login.html", {"request": {}, "error": f"主账号状态异常: {msg}", "redirect_uri": redirect_uri, "app_key": app_key})
    
    # 校验账号自身
    ok, msg = check_account_status(target_account, None)
    if not ok: return templates.TemplateResponse("login.html", {"request": {}, "error": f"账号状态异常: {msg}", "redirect_uri": redirect_uri, "app_key": app_key})

    # 4. 校验子系统访问权限（必须主账号有权）
    if app_key and main_user.role != "admin":
        app_record = db.query(models.Application).filter(models.Application.app_key == app_key).first()
        if app_record:
            access = db.query(models.UserAppAccess).filter(models.UserAppAccess.user_id == main_user.id, models.UserAppAccess.app_id == app_record.id).first()
            if not access:
                return templates.TemplateResponse("error.html", {"request": {}, "message": f"主账号未获得系统权限: {app_record.name}"})

    # 5. 创建令牌
    access_token = auth.create_access_token(data={"sub": username, "type": "sub" if is_sub else "main"})
    
    # 6. 跳转处理
    if redirect_uri == "/":
        target_url = "/admin/users" if main_user.role == "admin" else "/"
    else:
        sep = "&" if "?" in redirect_uri else "?"
        target_url = f"{redirect_uri}{sep}token={access_token}"
    
    response = RedirectResponse(url=target_url, status_code=303)
    response.set_cookie(key="sso_token", value=access_token, httponly=True, max_age=86400, samesite="lax")
    return response

@app.post("/profile/update")
async def update_profile(
    request: Request,
    full_name: str = Form(None),
    email: str = Form(None),
    avatar_url: str = Form(None),
    db: Session = Depends(get_db)
):
    """用户自行修改资料 (支持主/子账号)"""
    sso_token = request.cookies.get("sso_token")
    payload = auth.decode_token(sso_token)
    if not payload:
        raise HTTPException(status_code=401, detail="未登录")
    
    username = payload['sub']
    acc_type = payload.get("type", "main")
    
    if acc_type == "sub":
        sub = db.query(models.SubAccount).filter(models.SubAccount.username == username).first()
        if sub:
            if full_name: sub.full_name = full_name
            # 子账号模型不包含 email，此处忽略或由主账号管理
            db.commit()
            logger.info(f"子账号资料更新: {username}")
    else:
        user = db.query(models.User).filter(models.User.username == username).first()
        if user:
            if full_name: user.full_name = full_name
            if email: user.email = email
            if avatar_url: user.avatar_url = avatar_url
            db.commit()
            logger.info(f"主账号资料更新: {username}")
            
    return RedirectResponse(url="/", status_code=303)

@app.post("/profile/change-password")
async def update_my_password(
    request: Request,
    old_password: str = Form(...),
    new_password: str = Form(...),
    db: Session = Depends(get_db)
):
    """用户自行修改密码 (支持主/子账号，增加旧密码核验)"""
    sso_token = request.cookies.get("sso_token")
    payload = auth.decode_token(sso_token)
    if not payload:
        raise HTTPException(status_code=401, detail="未登录")
    
    username = payload['sub']
    acc_type = payload.get("type", "main")
    
    # 1. 提取旧密码哈希并验证
    target_account = None
    if acc_type == "sub":
        target_account = db.query(models.SubAccount).filter(models.SubAccount.username == username).first()
    else:
        target_account = db.query(models.User).filter(models.User.username == username).first()
        
    if not target_account or not auth.verify_password(old_password, target_account.hashed_password):
        # 如果是 HTML 请求，建议返回错误提示页面
        return templates.TemplateResponse("error.html", {"request": request, "message": "原密码验证失败，请重新输入"})

    # 2. 更新为新密码
    target_account.hashed_password = auth.get_password_hash(new_password)
    db.commit()
    logger.info(f"账号 {username}({acc_type}) 已成功修改密码")
            
    return RedirectResponse(url="/", status_code=303)

@app.post("/api/login")
async def login_api(user_in: schemas.UserCreate, db: Session = Depends(get_db)):
    """纯 API 登录接口，支持自定义 UI 调用"""
    user = db.query(models.User).filter(models.User.username == user_in.username).first()
    if not user or not auth.verify_password(user_in.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="用户名或密码不正确")
    
    access_token = auth.create_access_token(data={"sub": user.username, "email": user.email})
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "username": user.username,
            "email": user.email
        }
    }


@app.get("/logout")
async def logout(request: Request, redirect_uri: str = "/login", db: Session = Depends(get_db)):
    """退出登录并作废 Token"""
    sso_token = request.cookies.get("sso_token")
    if sso_token:
        # 写入 Redis (设置 TTL，例如 24 小时)
        if redis_client:
            redis_client.setex(f"blacklist:{sso_token}", 86400, "1")
            logger.info("Token 已加入 Redis 黑名单")
        
        # 写入数据库 (持久化备份)
        blacklisted = models.BlacklistedToken(
            token=sso_token,
            blacklisted_at=datetime.utcnow().isoformat()
        )
        db.add(blacklisted)
        db.commit()
        logger.info("用户登出，Token 已同步至数据库黑名单")

    response = RedirectResponse(url=redirect_uri)
    response.delete_cookie("sso_token")
    return response

# --- 用户管理后台路由 ---

async def get_current_admin(request: Request, db: Session = Depends(get_db)):
    """校验当前登录用户是否为管理员"""
    sso_token = request.cookies.get("sso_token")
    if not sso_token:
        raise HTTPException(status_code=401, detail="Not logged in")
    
    payload = auth.decode_token(sso_token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid token")
    
    user = db.query(models.User).filter(models.User.username == payload['sub']).first()
    if not user or user.role != "admin":
        # 如果是 HTML 请求，返回无权限页面
        return None
    return user

@app.get("/admin/users", response_class=HTMLResponse)
async def admin_users_page(request: Request, db: Session = Depends(get_db)):
    """渲染用户管理页面，包含角色检查和待审批项"""
    admin_user = await get_current_admin(request, db)
    if admin_user is None:
        return templates.TemplateResponse("error.html", {
            "request": request, 
            "message": "访问受限：您没有管理员权限进入该区域"
        })
    
    users = db.query(models.User).all()
    apps = db.query(models.Application).all()
    
    # 获取待审批请求
    raw_pending = db.query(models.ApplicationRequest).filter(models.ApplicationRequest.status == "PENDING").all()
    pending_requests = []
    for r in raw_pending:
        requester = db.query(models.User).filter(models.User.id == r.user_id).first()
        app_name = ""
        if r.request_type == "NEW_APP":
            app_name = r.app_name
        else:
            existing_app = db.query(models.Application).filter(models.Application.id == r.existing_app_id).first()
            app_name = existing_app.name if existing_app else "未知系统"
            
        pending_requests.append({
            "id": r.id,
            "username": requester.username if requester else "未知用户",
            "request_type": r.request_type,
            "app_name": app_name,
            "app_key": r.app_key,
            "homepage_url": r.homepage_url
        })
    
    # 权限映射
    access_records = db.query(models.UserAppAccess).all()
    user_permissions = {}
    for record in access_records:
        if record.user_id not in user_permissions:
            user_permissions[record.user_id] = []
        user_permissions[record.user_id].append(record.app_id)
        
    sub_accounts = db.query(models.SubAccount).all()
    
    return templates.TemplateResponse("users.html", {
        "request": request, 
        "admin_user": admin_user,
        "users": users, 
        "sub_accounts": sub_accounts,
        "apps": apps,
        "user_permissions": user_permissions,
        "pending_requests": pending_requests
    })

# --- 审批处理 ---

@app.post("/admin/approvals/{req_id}/approve")
async def approve_request(req_id: int, db: Session = Depends(get_db)):
    req = db.query(models.ApplicationRequest).filter(models.ApplicationRequest.id == req_id).first()
    if not req: return RedirectResponse(url="/admin/users", status_code=303)
    
    if req.request_type == "NEW_APP":
        # 1. 检查该应用是否已被其他审批操作创建 (幂等性校验)
        existing_app = db.query(models.Application).filter(
            (models.Application.name == req.app_name) | (models.Application.app_key == req.app_key)
        ).first()
        
        target_app_id = None
        if existing_app:
            # 应用已存在，直接获取 ID
            target_app_id = existing_app.id
            logger.info(f"系统 {req.app_name} 已存在，跳过创建步骤，直接执行授权逻辑")
        else:
            # 创建新应用
            new_app = models.Application(
                name=req.app_name,
                app_key=req.app_key,
                app_secret=secrets.token_urlsafe(32),
                homepage_url=req.homepage_url
            )
            db.add(new_app)
            db.flush()
            target_app_id = new_app.id
            
        # 2. 给申请人授权
        # 检查是否已有授权，防止重复插入
        exists_access = db.query(models.UserAppAccess).filter(
            models.UserAppAccess.user_id == req.user_id,
            models.UserAppAccess.app_id == target_app_id
        ).first()
        if not exists_access:
            access = models.UserAppAccess(user_id=req.user_id, app_id=target_app_id)
            db.add(access)
    else:
        # 3. 申请已有系统权限
        access_exists = db.query(models.UserAppAccess).filter(
            models.UserAppAccess.user_id == req.user_id,
            models.UserAppAccess.app_id == req.existing_app_id
        ).first()
        if not access_exists:
            access = models.UserAppAccess(user_id=req.user_id, app_id=req.existing_app_id)
            db.add(access)
        
    req.status = "APPROVED"
    db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/approvals/{req_id}/reject")
async def reject_request(req_id: int, db: Session = Depends(get_db)):
    req = db.query(models.ApplicationRequest).filter(models.ApplicationRequest.id == req_id).first()
    if req:
        req.status = "REJECTED"
        db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/apps/add")
async def add_app(
    name: str = Form(...),
    app_key: str = Form(...),
    homepage_url: str = Form(...),
    db: Session = Depends(get_db)
):
    """注册新子系统，自动生成 Secret"""
    app_secret = secrets.token_urlsafe(32) # 生成 32 位安全随机秘钥
    new_app = models.Application(
        name=name, 
        app_key=app_key, 
        app_secret=app_secret,
        homepage_url=homepage_url
    )
    db.add(new_app)
    db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/apps/delete/{app_id}")
async def delete_app(app_id: int, db: Session = Depends(get_db)):
    """删除子系统及其关联权限"""
    # 1. 删除权限关联
    db.query(models.UserAppAccess).filter(models.UserAppAccess.app_id == app_id).delete()
    # 2. 删除应用记录
    db.query(models.Application).filter(models.Application.id == app_id).delete()
    db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/users/update-access")
async def update_user_access(
    user_id: int = Form(...),
    app_ids: list[int] = Form([]),
    db: Session = Depends(get_db)
):
    """批量更新用户的子系统访问权限"""
    # 1. 删除旧权限
    db.query(models.UserAppAccess).filter(models.UserAppAccess.user_id == user_id).delete()
    
    # 2. 插入新权限
    for app_id in app_ids:
        access = models.UserAppAccess(user_id=user_id, app_id=app_id)
        db.add(access)
    
    db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/users/add")
async def add_user(
    username: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(None),
    email: str = Form(None),
    role: str = Form("user"),
    expires_at: str = Form(None),
    db: Session = Depends(get_db)
):
    """管理员手动添加用户，支持指定角色和到期时间"""
    # 处理日期格式
    formatted_exp = None
    if expires_at:
        formatted_exp = expires_at.replace("T", " ")
        if len(formatted_exp) == 16: formatted_exp += ":00"

    new_user = models.User(
        username=username,
        email=email or f"{username}@sso.local",
        full_name=full_name,
        hashed_password=auth.get_password_hash(password),
        role=role,
        status="active",
        expires_at=formatted_exp
    )
    db.add(new_user)
    db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/users/delete/{user_id}")
async def delete_user(user_id: int, db: Session = Depends(get_db)):
    """删除用户"""
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user:
        if user.username == "admin":
            raise HTTPException(status_code=400, detail="不能删除超级管理员")
        
        # 1. 级联删除名下所有子账号
        db.query(models.SubAccount).filter(models.SubAccount.main_user_id == user.id).delete()
        # 2. 级联删除权限关联
        db.query(models.UserAppAccess).filter(models.UserAppAccess.user_id == user.id).delete()
        # 3. 删除主账号
        db.delete(user)
        db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/users/update-password")
async def update_password(
    user_id: int = Form(...),
    new_password: str = Form(...),
    acc_type: str = Form("main"),
    db: Session = Depends(get_db)
):
    """管理员强制修改密码 (支持主/子账号)"""
    hashed_pwd = auth.get_password_hash(new_password)
    
    if acc_type == "sub":
        sub = db.query(models.SubAccount).filter(models.SubAccount.id == user_id).first()
        if sub:
            sub.hashed_password = hashed_pwd
            db.commit()
            logger.info(f"管理员重置了子账号密码: {sub.username}")
    else:
        user = db.query(models.User).filter(models.User.id == user_id).first()
        if user:
            user.hashed_password = hashed_pwd
            db.commit()
            logger.info(f"管理员重置了主账号密码: {user.username}")
            
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/users/update-role")
async def update_user_role(
    user_id: int = Form(...),
    role: str = Form(...),
    db: Session = Depends(get_db)
):
    """修改用户角色"""
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user and user.username != "admin": # 防止把超级管理员降级
        user.role = role
        db.commit()
    return RedirectResponse(url="/admin/users", status_code=303)

@app.post("/admin/users/edit")
async def admin_edit_user(
    user_id: int = Form(...),
    full_name: str = Form(None),
    email: str = Form(None),
    role: str = Form(None),
    password: str = Form(None),
    status_val: str = Form(None, alias="status"),
    expires_at: str = Form(None),
    acc_type: str = Form("main"),
    db: Session = Depends(get_db)
):
    """管理员强制修改账号资料 (支持主/子账号)"""
    if acc_type == "sub":
        sub = db.query(models.SubAccount).filter(models.SubAccount.id == user_id).first()
        if sub:
            if full_name: sub.full_name = full_name
            if password: sub.hashed_password = auth.get_password_hash(password)
            if status_val: sub.status = status_val
            db.commit()
            logger.info(f"管理员修改了子账号资料: {sub.username}")
    else:
        user = db.query(models.User).filter(models.User.id == user_id).first()
        if user:
            if full_name: user.full_name = full_name
            if email: user.email = email
            if role and user.username != "admin": user.role = role
            if password: user.hashed_password = auth.get_password_hash(password)
            if status_val: user.status = status_val
            if expires_at: 
                user.expires_at = expires_at.replace("T", " ")
                if len(user.expires_at) == 16: user.expires_at += ":00"
            db.commit()
            logger.info(f"管理员修改了主账号资料: {user.username}")
            
    return RedirectResponse(url="/admin/users", status_code=303)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
