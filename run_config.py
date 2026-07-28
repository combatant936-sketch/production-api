from app.config import get_settings

settings=get_settings()

print(settings.app_env)
print(settings.primary_model)
print(settings.cache_ttl_seconds)
print(settings.rate_limit)
print(settings.max_retries)
print(settings.log_level)
print(settings.is_production)
print(settings.langchain_tracing_v2)
print(settings.langchain_api_key)
print(settings.langchain_project)

print("config loaded successfully")
