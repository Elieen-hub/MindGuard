def call_qwen(messages: list, api_key: str) -> dict:
    """延迟导入 dashscope 并调用通义千问，支持多轮对话

    messages: [{'role':'user','content':...}, {'role':'assistant','content':...}, ...]
    """
    try:
        import dashscope
        from dashscope import Generation
    except Exception as e:
        return {'success': False, 'error': f'dashscope SDK 未安装: {e}'}

    dashscope.api_key = api_key
    try:
        response = Generation.call(
            model='qwen-turbo',
            messages=[
                {'role': 'system', 'content': '你是一个安全、专业的AI助手。'}
            ] + messages,   # 前面加上系统提示
            result_format='message',
            temperature=0.7,
            max_tokens=500
        )
        if getattr(response, 'status_code', 200) == 200:
            # 兼容不同 SDK 返回结构
            try:
                content = response.output.choices[0].message.content
            except Exception:
                content = getattr(response, 'text', '') or str(response)
            usage = getattr(response, 'usage', None)
            return {
                'success': True,
                'content': content,
                'usage': {
                    'input_tokens': getattr(usage, 'input_tokens', None) if usage else None,
                    'output_tokens': getattr(usage, 'output_tokens', None) if usage else None
                }
            }
        else:
            return {'success': False, 'error': f'API错误: {getattr(response, "code", "?")} - {getattr(response, "message", str(response))}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}