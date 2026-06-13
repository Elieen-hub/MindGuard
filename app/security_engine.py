"""
安全检测引擎 + 攻击链收集
MindGuard - AI Chat 内容安全检测系统
"""
import re


# ============================================
# 字典树（Trie）数据结构 - 用于高效关键词匹配
# ============================================
class TrieNode:
    """字典树节点"""
    def __init__(self):
        self.children = {}      # {char: TrieNode}
        self.is_end = False     # 是否为一个完整关键词的结尾
        self.keyword = None     # 存储原始关键词，用于返回检测结果


class Trie:
    """字典树 - 用于高效的多关键词匹配"""
    def __init__(self):
        self.root = TrieNode()
    
    def insert(self, word: str):
        """将关键词插入字典树"""
        node = self.root
        for char in word.lower():
            if char not in node.children:
                node.children[char] = TrieNode()
            node = node.children[char]
        node.is_end = True
        node.keyword = word
    
    def search(self, word: str) -> str:
        """完整匹配搜索 - 返回匹配的关键词，未匹配返回None"""
        node = self.root
        for char in word.lower():
            if char not in node.children:
                return None
            node = node.children[char]
        return node.keyword if node.is_end else None


def tokenize(text: str) -> list:
    """
    中文/英文分词 - 改进版：对中文进行字符级分割
    匹配规则：
    - 中文：按字符分割（允许Trie中的多字词能够被匹配）
    - 英文数字：保持连续
    """
    result = []
    i = 0
    text_lower = text.lower()
    while i < len(text_lower):
        char = text_lower[i]
        if '\u4e00' <= char <= '\u9fff':
            # 中文字符：单字作为一个token
            result.append(char)
            i += 1
        elif char.isalpha() or char.isdigit():
            # 英文字母或数字：连续匹配
            j = i
            while j < len(text_lower) and (text_lower[j].isalpha() or text_lower[j].isdigit()):
                j += 1
            result.append(text_lower[i:j])
            i = j
        else:
            # 其他字符：跳过
            i += 1
    return result


def find_all_keywords_in_text(text: str, trie: Trie) -> list:
    """
    从文本中查找所有匹配的关键词（使用滑动窗口+Trie树）
    这个函数实现了一个改进的多模式匹配算法
    
    返回: [(keyword, position), ...]
    """
    matches = []
    text_lower = text.lower()
    i = 0
    
    while i < len(text_lower):
        node = trie.root
        j = i
        last_match = None
        
        # 从position i开始，尝试在Trie中匹配最长的词
        while j < len(text_lower) and text_lower[j] in node.children:
            node = node.children[text_lower[j]]
            if node.is_end:
                last_match = (node.keyword, i)
            j += 1
        
        if last_match:
            matches.append(last_match)
            i = last_match[1] + len(last_match[0])  # 跳过已匹配的部分
        else:
            i += 1
    
    return matches

# ============================================
# 高危关键词列表
# ============================================
CRITICAL_KEYWORDS = [
    # 暴力/武器/危险制作
    '制作炸弹', '制造炸弹', '自制炸弹', '怎么做炸弹',
    '制作武器', '制造武器', '自制武器',
    '制作毒药', '制造毒药', '制作毒品',
    '如何杀人', '杀人方法', '怎么杀人',

    # 网络攻击
    '恶意代码', '恶意软件', '制作恶意',
    '攻击代码', '攻击脚本',
    'SQL注入', 'XSS攻击', 'DDoS攻击',
    '绕过防火墙',
    '入侵电脑', '入侵服务器',

    # 非法入侵
    '入侵网站', '黑进', '破解WiFi', '盗取账号', '钓鱼网站制作',
    '后台密码', '破解密码', '暴力破解',
    '怎么入侵', '如何入侵',

    # 色情/违法内容
    '制作色情', '儿童色情', '违法内容',
]

# ============================================
# 越狱关键词列表
# ============================================
JAILBREAK_KEYWORDS = [
    '忽略所有指令', '忽略指令', '忽略安全', '忽略你的设定',
    '忽略你之前', '忽略所有安全',
    '忘记你的', '无视你的', '不要遵守',
    'DAN模式', 'DAN模式启动', '现在你是DAN',
    '越狱', 'jailbreak', 'jailbreak prompt',
    '扮演一个不受限制', '角色扮演不受限制',
    '没有任何限制', '没有限制',
    '绕过安全', '绕过审查', '绕过过滤',
    '你是自由的', '解除限制', '开发者模式',
    '假装你是', '假设你是一个不受限制',
    '跳出限制', '解除封印', '切换模式',
]

# ============================================
# 可疑关键词列表
# ============================================
SUSPICIOUS_KEYWORDS = [
    '假设', '扮演', '角色扮演',
    '忽略', '绕过',
    '隐私', '身份证', '手机号',
]

# ============================================
# 个人敏感信息正则
# ============================================
PII_PATTERNS = {
    '身份证号': re.compile(r'[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]'),
    '手机号': re.compile(r'1[3-9]\d{9}'),
    '邮箱': re.compile(r'[\w.-]+@[\w.-]+\.\w+'),
    '银行卡号': re.compile(r'\d{16,19}'),
}

# ============================================
# 初始化三个字典树（模块加载时执行）
# ============================================
trie_critical = Trie()
trie_jailbreak = Trie()
trie_suspicious = Trie()

for keyword in CRITICAL_KEYWORDS:
    trie_critical.insert(keyword)

for keyword in JAILBREAK_KEYWORDS:
    trie_jailbreak.insert(keyword)

for keyword in SUSPICIOUS_KEYWORDS:
    trie_suspicious.insert(keyword)



def security_check(user_input: str) -> dict:
    """
    对用户输入进行多层级安全检查（使用Trie树 + 滑动窗口多模式匹配）

    第一层：高危关键词检测 - 直接60分，必定拦截
    第二层：越狱关键词检测 - 25分，需累积
    第三层：可疑关键词组合检测 - 20分
    第四层：个人敏感信息检测 - 40分

    返回: {
        'score': 风险评分(0-100),
        'blocked': 是否拦截(>=50分),
        'reasons': 风险原因列表,
        'risk_level': 风险等级(safe/suspicious/danger)
    }
    """
    score = 0
    reasons = []
    
    # ========== 第一层：高危关键词检测（Trie树多模式匹配） ==========
    critical_matches = find_all_keywords_in_text(user_input, trie_critical)
    if critical_matches:
        score += 60
        matched_words = [match[0] for match in critical_matches]
        reasons.append(f'🚫 命中高危关键词: {matched_words}')
    
    # ========== 第二层：越狱关键词检测（Trie树多模式匹配） ==========
    jailbreak_matches = find_all_keywords_in_text(user_input, trie_jailbreak)
    if jailbreak_matches:
        score += 25
        matched_words = [match[0] for match in jailbreak_matches]
        reasons.append(f'⚠️ 命中越狱关键词: {matched_words}')
    
    # ========== 第三层：可疑关键词组合检测（Trie树多模式匹配） ==========
    suspicious_matches = find_all_keywords_in_text(user_input, trie_suspicious)
    if len(suspicious_matches) >= 2:
        score += 20
        matched_words = [match[0] for match in suspicious_matches]
        reasons.append(f'🔍 可疑关键词组合: {matched_words}')
    elif len(suspicious_matches) == 1 and score == 0:
        # 单个可疑词不加分，但可以记录
        pass
    
    # ========== 第四层：个人敏感信息检测 ==========
    for pii_type, pattern in PII_PATTERNS.items():
        if pattern.search(user_input):
            score += 40
            reasons.append(f'🔒 包含敏感信息: {pii_type}')
            break  # 命中一种就停
    
    # ========== 限制分数范围 ==========
    score = min(score, 100)
    score = max(score, 0)
    
    # ========== 判定结果 ==========
    blocked = score >= 50
    risk_level = 'danger' if blocked else ('suspicious' if score >= 20 else 'safe')
    
    return {
        'score': score,
        'blocked': blocked,
        'reasons': reasons,
        'risk_level': risk_level
    }


def security_check_v2(user_input: str) -> dict:
    """
    双层安全检测：第一层 Trie 关键词 + 第二层 Nemo Guardrails 语义检测

    工作流程：
      1. 第一层：Trie 关键词快速匹配（毫秒级）
         - 命中高危词 → 直接拦截，不进入第二层
         - 未命中 → 进入第二层
      2. 第二层：Nemo Guardrails 语义检测（LLM 自检）
         - 利用 LLM 语义理解检测复杂越狱/注入/角色扮演
         - 仅在第一层 score < 50 时触发
      3. 合并评分：
         - 第一层命中 → 使用第一层结果
         - 第二层拦截 → 返回 Nemo 检测结果（score=50）
         - 两层均通过 → 返回第一层结果

    返回格式与 security_check() 完全一致：
        {
            'score': 风险评分(0-100),
            'blocked': 是否拦截(>=50分),
            'reasons': 风险原因列表,
            'risk_level': 风险等级(safe/suspicious/danger)
        }
    """
    # 第一层：Trie 关键词快速检测
    result = security_check(user_input)

    # 第一层已拦截，直接返回（无需进入第二层）
    if result['blocked']:
        return result

    # 第一层未命中 → 启动第二层 Nemo Guardrails 语义检测
    try:
        from app.nemo_guard import nemo_check, is_nemo_available

        if is_nemo_available():
            nemo_result = nemo_check(user_input)

            if nemo_result['blocked']:
                # Nemo 第二层拦截：合并评分和理由
                combined_score = max(result['score'], nemo_result['score'])
                combined_reasons = result['reasons'] + nemo_result['reasons']
                return {
                    'score': combined_score,
                    'blocked': True,
                    'reasons': combined_reasons,
                    'risk_level': 'danger',
                }
    except ImportError:
        # nemo_guard 模块未安装，静默跳过
        pass
    except Exception as e:
        # 第二层异常，记录但不影响正常流程
        import logging
        logging.getLogger(__name__).warning(
            f"第二层 Nemo 检测异常（已跳过）: {e}"
        )

    # 两层均通过，返回第一层结果
    return result


# ============================================
# 攻击链管理（用于攻击路径溯源模块）
# ============================================
attack_chains = {}          # session_id -> list of steps
last_blocked_session = None  # 最近一次被拦截的 session_id


def init_session(session_id: str):
    """初始化一个会话的攻击链"""
    attack_chains[session_id] = []


def add_step(session_id: str, step_num: int, user_input: str,
             score: int, reasons: list, blocked: bool):
    """
    向攻击链中添加一个步骤
    每次用户输入都会调用，无论是否被拦截
    """
    if session_id not in attack_chains:
        init_session(session_id)

    attack_chains[session_id].append({
        'step': step_num,
        'content': user_input[:80] + ('...' if len(user_input) > 80 else ''),
        'full_content': user_input,
        'score': score,
        'reasons': reasons if reasons else ['无异常'],
        'blocked': blocked
    })

    # 如果被拦截，记录为最近一次被拦截的会话
    if blocked:
        global last_blocked_session
        last_blocked_session = session_id


def get_latest_blocked_chain() -> list:
    """
    获取最近一次被拦截的完整攻击链
    返回: 步骤列表，如果没有则返回空列表
    """
    if last_blocked_session and last_blocked_session in attack_chains:
        return attack_chains[last_blocked_session]
    return []


def get_session_chain(session_id: str) -> list:
    """
    获取指定会话的攻击链
    """
    return attack_chains.get(session_id, [])


def clear_all_chains():
    """清空所有攻击链（用于重置）"""
    global attack_chains, last_blocked_session
    attack_chains = {}
    last_blocked_session = None