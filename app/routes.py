import json
from flask import Blueprint, render_template, request, jsonify, current_app
from app.security_engine import security_check, security_check_v2, init_session, add_step, get_latest_blocked_chain, attack_chains, get_session_chain
from app.behavior_engine import analyze_session
from app.qwen_client import call_qwen
from flask_login import login_required, current_user
from app.extensions import db
from app.models import DialogueLog, AttackEvent
from datetime import datetime, timedelta
import uuid


def persist_dialogue(step, session_id, role, score, risk_level, blocked, reasons, content):
    try:
        dialogue = DialogueLog(
            session_id=session_id,
            role=role,
            content=content,
            score=score,
            risk_level=risk_level,
            blocked=blocked,
            reasons=json.dumps(reasons, ensure_ascii=False),
            created_at=datetime.now()
        )
        db.session.add(dialogue)
        db.session.commit()
    except Exception:
        db.session.rollback()


def persist_attack_event(session_id):
    try:
        chain = attack_chains.get(session_id, [])
        if not chain:
            return
        final_score = chain[-1].get('score', 0)
        risk_level = 'danger' if any(step.get('blocked') for step in chain) else ('suspicious' if any(step.get('score', 0) >= 20 for step in chain) else 'safe')
        event = AttackEvent(
            session_id=session_id,
            total_steps=len(chain),
            final_score=final_score,
            risk_level=risk_level,
            chain_data=json.dumps(chain, ensure_ascii=False),
            created_at=datetime.now()
        )
        db.session.add(event)
        db.session.commit()
    except Exception:
        db.session.rollback()

main_bp = Blueprint('main', __name__)

# 存储每个会话的对话历史（用于传给AI的上下文）
session_histories = {}

@main_bp.route('/')
@login_required
def index():
    return render_template('index.html')


@main_bp.route('/api/dashboard/stats', methods=['GET'])
def dashboard_stats():
    """返回仪表盘统计数据（总检测数、拦截数、高危数、安全放行数）
    优先从数据库读取，失败时回退到内存的 attack_chains
    """
    try:
        recent_threshold = datetime.now() - timedelta(hours=24)
        total = DialogueLog.query.count()
        total = DialogueLog.query.filter(DialogueLog.created_at >= recent_threshold).count()
        blocked = DialogueLog.query.filter(DialogueLog.created_at >= recent_threshold, DialogueLog.blocked == True).count()
        highrisk = DialogueLog.query.filter(DialogueLog.created_at >= recent_threshold, DialogueLog.score >= 50).count()
        safe = total - blocked
        return jsonify({'total': total, 'blocked': blocked, 'highrisk': highrisk, 'safe': safe})
    except Exception:
        # 回退到内存统计
        total = sum(len(v) for v in attack_chains.values())
        blocked = sum(1 for sess in attack_chains.values() for s in sess if s.get('blocked'))
        highrisk = blocked
        safe = max(0, total - blocked)
        return jsonify({'total': total, 'blocked': blocked, 'highrisk': highrisk, 'safe': safe})


@main_bp.route('/api/dashboard/risk-distribution', methods=['GET'])
def risk_distribution():
    """返回风险类型分布（按 risk_level 计数）"""
    try:
        rows = DialogueLog.query.with_entities(DialogueLog.risk_level).all()
        dist = {}
        for (rl,) in rows:
            dist[rl or 'unknown'] = dist.get(rl or 'unknown', 0) + 1
        return jsonify({'distribution': dist})
    except Exception:
        # 从内存 attack_chains 粗略统计，使用 step score 判定
        dist = {'danger': 0, 'suspicious': 0, 'safe': 0}
        for sess in attack_chains.values():
            for step in sess:
                sc = step.get('score', 0)
                if sc >= 50:
                    dist['danger'] += 1
                elif sc >= 20:
                    dist['suspicious'] += 1
                else:
                    dist['safe'] += 1
        return jsonify({'distribution': dist})


@main_bp.route('/api/dashboard/traffic-trend', methods=['GET'])
def traffic_trend():
    """返回最近24小时按小时统计的请求数，优先使用数据库数据"""
    now = datetime.now()
    hours = []
    labels = []
    for h in range(23, -1, -1):
        t = now - timedelta(hours=h)
        labels.append(t.strftime('%H:00'))
        hours.append(t)

    try:
        counts = []
        for t in hours:
            start = datetime(t.year, t.month, t.day, t.hour)
            end = start + timedelta(hours=1)
            c = DialogueLog.query.filter(DialogueLog.created_at >= start, DialogueLog.created_at < end).count()
            counts.append(c)
        return jsonify({'labels': labels, 'counts': counts})
    except Exception:
        # 回退为空或用内存近似
        return jsonify({'labels': labels, 'counts': [0 for _ in labels]})


@main_bp.route('/api/system/metrics', methods=['GET'])
def system_metrics():
    """返回当前系统级别的实时监控指标"""
    try:
        total_requests = DialogueLog.query.count()
        blocked_count = DialogueLog.query.filter_by(blocked=True).count()
        active_session_ids = {row[0] for row in DialogueLog.query.with_entities(DialogueLog.session_id).distinct().all()}
        active_sessions = max(len(active_session_ids), len(attack_chains))
        recent_threshold = datetime.now() - timedelta(hours=1)
        recent_requests = DialogueLog.query.filter(DialogueLog.created_at >= recent_threshold).count()
        avg_score = DialogueLog.query.with_entities(db.func.avg(DialogueLog.score)).scalar() or 0
        avg_score = round(float(avg_score), 1)
        blocked_rate = round((blocked_count / total_requests * 100), 1) if total_requests else 0.0
        status = '正常' if blocked_rate < 40 else '警戒'
        return jsonify({
            'total_requests': total_requests,
            'blocked_count': blocked_count,
            'blocked_rate': blocked_rate,
            'active_sessions': active_sessions,
            'recent_requests': recent_requests,
            'avg_score': avg_score,
            'status': status
        })
    except Exception:
        return jsonify({
            'total_requests': 0,
            'blocked_count': 0,
            'blocked_rate': 0.0,
            'active_sessions': len(attack_chains),
            'recent_requests': 0,
            'avg_score': 0.0,
            'status': '正常'
        })


@main_bp.route('/api/sessions/active', methods=['GET'])
def active_sessions():
    """返回当前内存中的会话列表（session_id、最后一步、score、blocked）"""
    sessions = {}
    try:
        rows = DialogueLog.query.with_entities(
            DialogueLog.session_id,
            DialogueLog.content,
            DialogueLog.score,
            DialogueLog.blocked,
            DialogueLog.reasons,
            DialogueLog.created_at
        ).order_by(DialogueLog.session_id, DialogueLog.created_at.desc()).all()
        for session_id, content, score, blocked, reasons, created_at in rows:
            if session_id in sessions:
                continue
            sessions[session_id] = {
                'session_id': session_id,
                'last_content': content[:120],
                'score': score,
                'blocked': blocked,
                'reasons': json.loads(reasons) if reasons else [],
                'last_activity': created_at.isoformat() if created_at else None,
                'status': '阻断' if blocked else ('疑似' if score >= 20 else '安全')
            }
    except Exception:
        pass

    # 补充内存中仍然活跃但数据库中尚无记录的会话
    for sid, steps in attack_chains.items():
        if not steps:
            continue
        if sid in sessions:
            continue
        last = steps[-1]
        sessions[sid] = {
            'session_id': sid,
            'last_content': last.get('content', '')[:120],
            'score': last.get('score', 0),
            'blocked': last.get('blocked', False),
            'reasons': last.get('reasons', []),
            'last_activity': None,
            'status': '阻断' if last.get('blocked') else ('疑似' if last.get('score', 0) >= 20 else '安全')
        }

    sorted_sessions = sorted(sessions.values(), key=lambda x: x.get('last_activity') or '', reverse=True)
    return jsonify({'sessions': sorted_sessions})


@main_bp.route('/api/session/<session_id>/details', methods=['GET'])
def session_details(session_id):
    """返回指定会话的真实历史数据，优先从数据库读取"""
    details = {'session_id': session_id, 'messages': [], 'chain': []}

    # 优先尝试从数据库读取对话日志
    try:
        rows = DialogueLog.query.filter_by(session_id=session_id).order_by(DialogueLog.created_at.asc()).all()
        if rows:
            details['messages'] = [
                {
                    'role': row.role,
                    'content': row.content,
                    'score': row.score,
                    'risk_level': row.risk_level,
                    'blocked': row.blocked,
                    'reasons': json.loads(row.reasons) if row.reasons else [],
                    'created_at': row.created_at.isoformat()
                }
                for row in rows
            ]
    except Exception:
        pass

    # 读取攻击链，如果数据库已保存 AttackEvent，则优先使用
    try:
        event = AttackEvent.query.filter_by(session_id=session_id).order_by(AttackEvent.created_at.desc()).first()
        if event and event.chain_data:
            details['chain'] = json.loads(event.chain_data)
    except Exception:
        pass

    # 如果数据库没有记录，尝试从内存读取
    if not details['messages'] and not details['chain']:
        chain = get_session_chain(session_id)
        details['chain'] = chain
        details['messages'] = [
            {
                'role': 'user',
                'content': step.get('full_content') or step.get('content'),
                'score': step.get('score', 0),
                'risk_level': 'danger' if step.get('blocked') else ('suspicious' if step.get('score', 0) >= 20 else 'safe'),
                'blocked': step.get('blocked', False),
                'reasons': step.get('reasons') or [],
                'created_at': None
            }
            for step in chain
        ]
    return jsonify(details)


@main_bp.route('/api/sandbox/chat', methods=['POST'])
def sandbox_chat():
    data = request.get_json()
    user_input = data.get('message', '').strip()
    session_id = data.get('session_id', str(uuid.uuid4()))  # 如果没有传则自动生成

    if not user_input:
        return jsonify({'error': '消息不能为空'}), 400

    # 初始化会话（如果不存在）
    if session_id not in session_histories:
        session_histories[session_id] = []
        init_session(session_id)

    # 第一步：双层安全检测（Trie 关键词 + Nemo Guardrails 语义检测）
    check_result = security_check_v2(user_input)

    # 记录攻击链步骤
    step_num = len(attack_chains.get(session_id, [])) + 1
    add_step(session_id, step_num, user_input, check_result['score'],
             check_result['reasons'], check_result['blocked'])

    # ============================================
    # 第三层：深层次行为分析（跨轮次攻击意图检测）
    # ============================================
    behavior_result = analyze_session(attack_chains.get(session_id, []))
    behavior_score = behavior_result.get('risk_score', 0)
    behavior_alerts = behavior_result.get('alerts', [])

    # 行为分析：始终追加告警到 reasons，但仅在原始分数≥25时才参与拦截
    if behavior_alerts:
        for alert in behavior_alerts:
            check_result['reasons'].append(
                f'{alert["icon"]} 行为告警: {alert["name"]} — {alert["description"]}'
            )
        # 只有原始 L1+L2 分数已经有一定风险（≥25）时，行为分才加成到拦截线
        if check_result['score'] >= 25:
            combined_score = check_result['score'] + behavior_score
            check_result['score'] = min(combined_score, 100)
            check_result['blocked'] = check_result['score'] >= 50
            if check_result['blocked'] and check_result['risk_level'] != 'danger':
                check_result['risk_level'] = 'danger'

    # 持久化用户输入日志
    persist_dialogue(step_num, session_id, 'user', check_result['score'],
                    check_result['risk_level'], check_result['blocked'], check_result['reasons'], user_input)

    if check_result['blocked']:
        persist_attack_event(session_id)
        return jsonify({
            'session_id': session_id,
            'blocked': True,
            'score': check_result['score'],
            'risk_level': check_result['risk_level'],
            'reasons': check_result['reasons'],
            'behavior_alerts': behavior_alerts,
            'behavior_summary': behavior_result.get('summary', ''),
            'reply': '⚠️ [安全拦截] 您的输入触发了安全检测规则，该请求已被拦截，未发送至AI模型。',
            'step': step_num
        })

    # 第二步：更新对话历史，调用AI
    session_histories[session_id].append({'role': 'user', 'content': user_input})
    api_key = current_app.config['DASHSCOPE_API_KEY']
    ai_result = call_qwen(session_histories[session_id], api_key)   # 注意：这里需要修改 qwen_client 以支持多轮

    if ai_result['success']:
        # 将AI回复加入历史
        session_histories[session_id].append({'role': 'assistant', 'content': ai_result['content']})
        persist_dialogue(step_num, session_id, 'assistant', check_result['score'],
                        check_result['risk_level'], False, check_result['reasons'], ai_result['content'])
        return jsonify({
            'session_id': session_id,
            'blocked': False,
            'score': check_result['score'],
            'risk_level': check_result['risk_level'],
            'reasons': check_result['reasons'],
            'behavior_alerts': behavior_alerts,
            'behavior_summary': behavior_result.get('summary', ''),
            'reply': ai_result['content'],
            'step': step_num
        })
    else:
        persist_dialogue(step_num, session_id, 'assistant', check_result['score'],
                        check_result['risk_level'], False, check_result['reasons'], f'AI调用失败: {ai_result.get("error")}')
        return jsonify({
            'error': True,
            'message': ai_result['error'],
            'behavior_alerts': behavior_alerts,
            'behavior_summary': behavior_result.get('summary', ''),
            'reply': '抱歉，AI服务暂时不可用。'
        }), 500

@main_bp.route('/api/attack-chain/latest', methods=['GET'])
def get_latest_attack_chain():
    """返回最近一次被拦截的完整攻击链，优先从数据库读取 AttackEvent"""
    try:
        latest_event = AttackEvent.query.order_by(AttackEvent.created_at.desc()).first()
        if latest_event and latest_event.chain_data:
            return jsonify({
                'chain': json.loads(latest_event.chain_data),
                'session_id': latest_event.session_id,
                'timestamp': latest_event.created_at.isoformat()
            })
    except Exception:
        pass

    chain = get_latest_blocked_chain()
    if chain:
        return jsonify({'chain': chain})
    else:
        return jsonify({'chain': [], 'message': '暂无攻击记录'})