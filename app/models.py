from app.extensions import db
from datetime import datetime


class DialogueLog(db.Model):
    __tablename__ = 'dialogue_log'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    session_id = db.Column(db.String(100), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    content = db.Column(db.Text, nullable=False)
    score = db.Column(db.Integer, default=0)
    risk_level = db.Column(db.String(20), default='safe')
    blocked = db.Column(db.Boolean, default=False)
    reasons = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.now)


class AttackEvent(db.Model):
    __tablename__ = 'attack_event'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    session_id = db.Column(db.String(100), nullable=False)
    total_steps = db.Column(db.Integer, default=0)
    final_score = db.Column(db.Integer, default=0)
    risk_level = db.Column(db.String(20), default='danger')
    chain_data = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.now)


class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='tester')
    created_at = db.Column(db.DateTime, default=datetime.now)

    # Flask-Login 需要的属性
    @property
    def is_authenticated(self):
        return True

    @property
    def is_active(self):
        return True

    @property
    def is_anonymous(self):
        return False

    def get_id(self):
        return str(self.id)