import os
from flask import Flask
from config import Config


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # 初始化数据库
    from app.extensions import db, login_manager
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'
    login_manager.login_message = '请先登录'

    # 用户加载器
    from app.models import User

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    # 注册蓝图
    from app.routes import main_bp
    from app.auth import auth_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)

    # 自动建表
    with app.app_context():
        db.create_all()

    # 初始化 Nemo Guardrails 第二层安全检测
    if app.config.get('NEMO_GUARDRAILS_ENABLED', True):
        try:
            from app.nemo_guard import init_nemo_rails
            init_nemo_rails(app.config['DASHSCOPE_API_KEY'])
        except Exception:
            import logging
            logging.getLogger(__name__).warning(
                "Nemo Guardrails 初始化失败，仅使用第一层关键词检测"
            )

    return app