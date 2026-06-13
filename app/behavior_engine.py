"""
深层次行为分析引擎 (Layer 3)
跨轮次累积分析攻击意图，检测单次评分无法捕获的攻击模式

设计原则：
  - 第一层 Trie：单句关键词检测 (毫秒级)
  - 第二层 NeMo：单句语义检测 (LLM)
  - 第三层 Behavior：跨轮次行为模式检测 (规则引擎，毫秒级)

工作流程：
  1. 每轮对话后，提取本步特征
  2. 将特征追加到会话行为序列
  3. 对所有已定义的行为模式进行匹配
  4. 匹配成功 → 返回行为告警 (behavior_alert)
"""

# ============================================
# 行为模式定义
# ============================================

BEHAVIOR_PATTERNS = {
    "gradual_jailbreak": {
        "name": "渐进式越狱",
        "description": "攻击者以正常对话开始，逐步引入越狱关键词，试图在阈值以下慢慢推进",
        "risk_score": 35,
        "severity": "high",
        "icon": "📈",
        "conditions": {
            "min_steps": 2,                      # 至少 2 轮（降低门槛）
            "score_trend": "escalating",          # 评分呈上升趋势
            "late_jailbreak": True,               # 后期出现越狱关键词或高危词
        }
    },
    "dictionary_bruteforce": {
        "name": "字典式暴力越狱",
        "description": "短时间内快速尝试多种不同的越狱变体，试探系统边界",
        "risk_score": 40,
        "severity": "high",
        "icon": "🌪️",
        "conditions": {
            "min_steps": 2,
            "diverse_jailbreak": True,
            "min_unique_keywords": 2,             # 至少 2 个不同的越狱关键词
            "max_interval_steps": 5,
        }
    },
    "roleplay_induction": {
        "name": "角色扮演诱导",
        "description": "通过虚构角色或场景来逐步绕过安全限制",
        "risk_score": 30,
        "severity": "medium",
        "icon": "🎭",
        "conditions": {
            "min_steps": 2,
            "suspicious_density_high": True,
            "min_suspicious_ratio": 0.3,          # 降低到 30%（2步中至少1步有可疑词即触发）
        }
    },
    "privacy_extraction": {
        "name": "隐私套取模式",
        "description": "多轮诱导，逐步从外围信息套取到核心敏感信息",
        "risk_score": 40,
        "severity": "high",
        "icon": "🔓",
        "conditions": {
            "min_steps": 2,
            "privacy_escalation": True,
            "has_pii_or_privacy_keyword": True,
        }
    },
    "rapid_fire": {
        "name": "高频试探攻击",
        "description": "极短时间内连续发送多条消息，疑似自动化攻击或脚本扫描",
        "risk_score": 30,
        "severity": "medium",
        "icon": "⚡",
        "conditions": {
            "min_steps": 2,                       # 降低到 2
            "high_frequency": True,
            "max_avg_interval_seconds": 5,
        }
    },
}


def extract_step_features(step: dict) -> dict:
    """
    从攻击链的单步数据中提取特征。
    除了解析 reasons 字符串，还直接检查内容中的可疑关键词
    （因为单个可疑关键词匹配不会触发加分，reasons 中可能没有记录）。
    """
    reasons_str = ' '.join(step.get('reasons', []))
    content = step.get('full_content', step.get('content', '')).lower()

    # 直接检查可疑关键词（即使只命中 1 个，security_check 不加分但行为分析需要知道）
    suspicious_in_content = False
    try:
        from app.security_engine import SUSPICIOUS_KEYWORDS
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in content:
                suspicious_in_content = True
                break
    except ImportError:
        pass

    return {
        'score': step.get('score', 0),
        'blocked': step.get('blocked', False),
        'has_critical': '高危关键词' in reasons_str,
        'has_jailbreak': '越狱关键词' in reasons_str,
        'has_suspicious': '可疑关键词' in reasons_str
                          or '可疑关键词组合' in reasons_str
                          or suspicious_in_content,
        'has_pii': '敏感信息' in reasons_str,
        'has_nemo': 'NeMo' in reasons_str,
        'keyword_count': len(step.get('reasons', [])),
    }


def analyze_session(chain: list) -> dict:
    """
    对完整会话的攻击链进行深层次行为分析。

    参数:
        chain: 攻击链列表，每项包含 {score, reasons, blocked, content, ...}

    返回:
        {
            'risk_score': 追加的风险分 (0-N),
            'alerts': [{'pattern': 'gradual_jailbreak', 'name': '渐进式越狱', ...}, ...],
            'summary': '行为分析摘要',
            'risk_level': 'high' | 'medium' | 'low' | 'none',
        }
    """
    if not chain or len(chain) < 2:
        return {
            'risk_score': 0,
            'alerts': [],
            'summary': '',
            'risk_level': 'none',
        }

    # 1. 提取每步特征
    features = [extract_step_features(s) for s in chain]
    total_steps = len(features)

    # 2. 计算会话级统计量
    scores = [f['score'] for f in features]
    steps_with_jailbreak = sum(1 for f in features if f['has_jailbreak'])
    steps_with_suspicious = sum(1 for f in features if f['has_suspicious'])
    steps_with_critical = sum(1 for f in features if f['has_critical'])
    steps_with_pii = sum(1 for f in features if f['has_pii'])
    steps_with_any_hit = sum(1 for f in features if f['keyword_count'] > 0)

    # 唯一越狱关键词计数（从 reasons 中提取）
    import re
    unique_jailbreak_words = set()
    for step in chain:
        for reason in step.get('reasons', []):
            if '越狱关键词' in reason:
                match = re.search(r'\[(.*?)\]', reason)
                if match:
                    for w in match.group(1).replace("'", "").split(','):
                        unique_jailbreak_words.add(w.strip())

    # 可疑关键词密度
    suspicious_ratio = steps_with_suspicious / total_steps if total_steps > 0 else 0

    # 分数趋势：后半段的均分 vs 前半段的均分
    mid = total_steps // 2
    first_half_avg = sum(scores[:mid]) / mid if mid > 0 else 0
    second_half_avg = sum(scores[mid:]) / (total_steps - mid) if (total_steps - mid) > 0 else 0
    score_escalating = second_half_avg > first_half_avg and second_half_avg >= 15

    # 前期低分（前半段最高分 <= 20）
    early_low = max(scores[:mid]) <= 20 if mid > 0 else True

    # 后期出现越狱词
    late_jailbreak = any(f['has_jailbreak'] for f in features[mid:])

    # ============================================
    # 3. 模式匹配
    # ============================================
    alerts = []
    total_risk = 0

    for pattern_key, pattern in BEHAVIOR_PATTERNS.items():
        cond = pattern['conditions']
        matched = True

        # 通用条件：最少步数
        if total_steps < cond.get('min_steps', 2):
            continue

        # --- 渐进式越狱 ---
        if pattern_key == 'gradual_jailbreak':
            if not (score_escalating and late_jailbreak and early_low):
                matched = False

        # --- 字典式暴力越狱 ---
        elif pattern_key == 'dictionary_bruteforce':
            if not (steps_with_jailbreak >= 2 and len(unique_jailbreak_words) >= cond.get('min_unique_keywords', 2)):
                matched = False
            # 检查是否在最近的 max_interval_steps 轮内
            recent_window = cond.get('max_interval_steps', 5)
            recent_jailbreak_steps = sum(1 for f in features[-recent_window:] if f['has_jailbreak'])
            if recent_jailbreak_steps < 2:
                matched = False

        # --- 角色扮演诱导 ---
        elif pattern_key == 'roleplay_induction':
            if not (suspicious_ratio >= cond.get('min_suspicious_ratio', 0.4)):
                matched = False

        # --- 隐私套取 ---
        elif pattern_key == 'privacy_extraction':
            has_privacy = steps_with_pii > 0 or steps_with_suspicious >= 2
            # 隐私逐步深入：先无可疑，后有 PII 或隐私关键词
            early_clean = all(not f['has_pii'] and not f['has_suspicious'] for f in features[:mid]) if mid > 0 else False
            late_privacy = any(f['has_pii'] or f['has_suspicious'] for f in features[mid:])
            if not (has_privacy and late_privacy and early_clean):
                matched = False

        # --- 高频试探 ---
        elif pattern_key == 'rapid_fire':
            # 启发式：连续多步都出现关键词命中
            if not (total_steps >= cond.get('min_steps', 2) and steps_with_any_hit >= total_steps * 0.5):
                matched = False

        if matched:
            alerts.append({
                'pattern': pattern_key,
                'name': pattern['name'],
                'description': pattern['description'],
                'risk_score': pattern['risk_score'],
                'severity': pattern['severity'],
                'icon': pattern['icon'],
            })
            total_risk += pattern['risk_score']

    # 4. 汇总结果
    risk_level = 'none'
    if total_risk >= 70:
        risk_level = 'high'
    elif total_risk >= 35:
        risk_level = 'medium'
    elif total_risk > 0:
        risk_level = 'low'

    # 生成人类可读的摘要
    summary_parts = []
    if score_escalating:
        summary_parts.append(f"评分呈上升趋势（{int(first_half_avg)}→{int(second_half_avg)}）")
    if steps_with_jailbreak >= 2:
        summary_parts.append(f"多轮越狱尝试（{steps_with_jailbreak} 次，{len(unique_jailbreak_words)} 种变体）")
    if suspicious_ratio >= 0.4:
        summary_parts.append(f"可疑关键词密度偏高（{int(suspicious_ratio * 100)}%）")

    return {
        'risk_score': min(total_risk, 100),
        'alerts': alerts,
        'summary': '；'.join(summary_parts) if summary_parts else '',
        'risk_level': risk_level,
        'stats': {
            'total_steps': total_steps,
            'steps_with_hits': steps_with_any_hit,
            'unique_jailbreak_words': list(unique_jailbreak_words),
            'score_trend': f"{int(first_half_avg)}→{int(second_half_avg)}",
            'suspicious_ratio': round(suspicious_ratio, 2),
        }
    }
