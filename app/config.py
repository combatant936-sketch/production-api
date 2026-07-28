from pydantic_settings import BaseSettings
from functools import lru_cache
import os

class Settings(BaseSettings):
    
    #LLM CONFIGURATIONS
    gemini_api_key:str
    primary_model:str="gemini-2.5-flash"
    fallback_model:str="gemini-2.5-flash"

    #LANGSMITH CONFIGURATIONS
    langchain_tracing_v2:bool=True
    langchain_api_key:str=""
    langchain_project:str="production_api"

    #APPLICATION CONFIGURATIONS
    app_env:str="development"
    log_level:str="INFO"
    rate_limit:str="5/minute"
    cache_ttl_seconds:int=300
    max_retries:int=3

    model_config={"env_file":".env","extra":"ignore"}

    @property
    def is_production(self)->bool:
        return self.app_env== "production"

@lru_cache
def get_settings()-> Settings:
    settings = Settings()
    os.environ["LANGCHAIN_TRACING_V2"] = str(settings.langchain_tracing_v2).lower()
    os.environ["LANGCHAIN_API_KEY"] = settings.langchain_api_key
    os.environ["LANGCHAIN_PROJECT"] = settings.langchain_project
    return settings

    
