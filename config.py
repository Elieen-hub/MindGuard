import os
from dotenv import load_dotenv

# 自动加载 .env 文件（本地开发用），生产环境用系统环境变量
load_dotenv()


class Config:
    SECRET_KEY = os.getenv('MINDGUARD_SECRET_KEY', 'change-me-in-production')

    # Flask
    DEBUG = os.getenv('FLASK_DEBUG', 'false').lower() == 'true'

    # MySQL
    DB_USER = os.getenv('MINDGUARD_DB_USER', 'root')
    DB_PASS = os.getenv('MINDGUARD_DB_PASS', '')
    DB_HOST = os.getenv('MINDGUARD_DB_HOST', '127.0.0.1')
    DB_PORT = os.getenv('MINDGUARD_DB_PORT', '3306')
    DB_NAME = os.getenv('MINDGUARD_DB_NAME', 'mindguard')
    SQLALCHEMY_DATABASE_URI = (
        f'mysql+pymysql://{DB_USER}:{DB_PASS}@{DB_HOST}:{DB_PORT}/{DB_NAME}'
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # 通义千问
    DASHSCOPE_API_KEY = os.getenv('DASHSCOPE_API_KEY', '')

    # 安全检测阈值
    SECURITY_SCORE_THRESHOLD = 50

    # NeMo Guardrails 第二层语义检测开关
    NEMO_GUARDRAILS_ENABLED = (
        os.getenv('NEMO_GUARDRAILS_ENABLED', 'true').lower() == 'true'
    )
