from pydantic import BaseModel,Field
from datetime import datetime,timezone

#REQUEST MODELS
class ChatRequest(BaseModel):
    """Incomming chat request"""
    message:str=Field(...,
    min_length=1,
    max_length=1000,
    description="the user's message to agent")

    thread_id: str = Field(default="default", description="conversation id")

class ChatResponse(BaseModel):
    """Chat response returned to the client"""
    response:str
    thread_id:str
    model_used:str
    cached:bool=False
    processing_time_ms:float
    security_notes: list[str] = Field(default_factory=list, description="Security warnings (PII masking, injections, etc.)")
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class HealthResponse(BaseModel):
    """Health check response"""
    status:str="healthy"
    environment:str
    version:str="1.0.0"
    checks:dict={}

class MetricsResponse(BaseModel):
    """Monitoring endpoint response"""
    total_requests: int
    total_errors: int
    error_rate: str
    avg_latency_ms: float
    total_input_tokens: int
    total_output_tokens: int
    cache_hit_rate: str

class ErrorResponse(BaseModel):
    """Standard error response"""
    error:str
    detail:str|None=None
    request_id:str|None=None

    
    

    
