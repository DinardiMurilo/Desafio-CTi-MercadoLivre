import sys
import types
import pytest
from meli_cti.llm import create_llm, LLMConfigurationError, _http_status
from meli_cti.agent import _ai_failure_code


def test_google_requires_own_key():
    with pytest.raises(LLMConfigurationError, match="GOOGLE_API_KEY"):
        create_llm("google", "openai-secret", "configured-model")


@pytest.mark.parametrize("model", ["Gemini 4 Hydrogen", "gemini-4\thydrogen", "gemini-4\nhydrogen"])
def test_google_rejects_display_names_before_creating_sdk_client(model):
    with pytest.raises(LLMConfigurationError) as caught:
        create_llm("google", None, model, google_api_key="private-test-key")

    assert caught.value.code == "ai_model_identifier"
    assert "identificador da API" in str(caught.value)
    assert "private-test-key" not in str(caught.value)


@pytest.mark.parametrize("model", ["gemini-4-hydrogen", "models/gemini-4-hydrogen"])
def test_google_preserves_api_model_identifier(monkeypatch, model):
    captured = {}

    class FakeModel:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setitem(sys.modules, "langchain_google_genai", types.SimpleNamespace(ChatGoogleGenerativeAI=FakeModel))
    llm = create_llm("google", None, model, google_api_key="private-test-key")

    assert llm.model_name == model
    assert captured["model"] == model
    assert captured["vertexai"] is False


@pytest.mark.parametrize("provider,module,class_name", [
    ("google", "langchain_google_genai", "ChatGoogleGenerativeAI"),
    ("openai", "langchain_openai", "ChatOpenAI"),
])
def test_provider_routes_correct_credentials(monkeypatch, provider, module, class_name):
    captured = {}
    class FakeModel:
        def __init__(self, **kwargs):
            captured.update(kwargs)
    monkeypatch.setitem(sys.modules, module, types.SimpleNamespace(**{class_name: FakeModel}))
    llm = create_llm(provider, "openai-test", "configured-model", google_api_key="google-test")
    assert llm.provider == provider
    assert captured["api_key"] == ("google-test" if provider == "google" else "openai-test")
    assert captured["model"] == "configured-model"


@pytest.mark.parametrize("status,code", [
    (429, "ai_rate_limit"), (401, "ai_access_denied"),
    (403, "ai_access_denied"), (404, "ai_model_unavailable"),
    (400, "ai_invalid_request"), (503, "ai_service_unavailable"),
    (500, "ai_unavailable"),
])
def test_provider_failure_classification_from_chained_error(status, code):
    provider_error = Exception("sensitive response")
    provider_error.status_code = status
    wrapper = RuntimeError("graph failed")
    wrapper.__cause__ = provider_error
    assert _http_status(wrapper) == status
    assert _ai_failure_code(wrapper) == code


def test_google_retries_one_503_without_repeating_other_errors(monkeypatch):
    from meli_cti.agent_models import ThreatAssessment
    from meli_cti.llm import GoogleStructuredLLM

    calls = []
    delays = []
    error = RuntimeError("provider unavailable")
    error.status_code = 503

    class Structured:
        async def ainvoke(self, messages):
            calls.append(messages)
            if len(calls) == 1:
                raise error
            return ThreatAssessment()

    class Model:
        def with_structured_output(self, schema, method):
            assert method == "json_schema"
            return Structured()

    async def no_wait(seconds):
        delays.append(seconds)

    monkeypatch.setattr("meli_cti.llm.asyncio.sleep", no_wait)
    llm = GoogleStructuredLLM.__new__(GoogleStructuredLLM)
    llm.model_name = "test-model"
    llm._model = Model()
    coroutine = llm.generate(ThreatAssessment, "instructions", {"example": True})
    try:
        coroutine.send(None)
    except StopIteration as completed:
        result = completed.value
    else:
        pytest.fail("the mocked request unexpectedly yielded control")
    assert isinstance(result, ThreatAssessment)
    assert len(calls) == 2
    assert len(delays) == 1 and 2 <= delays[0] < 3
