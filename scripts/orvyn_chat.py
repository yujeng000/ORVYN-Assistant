from datetime import UTC, datetime, timedelta

from config.provider_env import load_provider_env
from interfaces.orchestration import AIRole, OrchestrationTask, TaskPriority
from interfaces.provider import AIMessage, AIRequest
from interfaces.security import AuthorizationDecision, AuthorizationResult
from knowledge.models.registry import InMemoryModelRegistry
from orchestration.provider_composition import compose_ai_provider_layer
from providers.groq.runtime import load_groq_provider_registration


class UnusedORVYNRuntime:
    @property
    def runtime_id(self) -> str:
        return "interactive-groq-test"

    def generate(self, request):
        raise RuntimeError("Local ORVYN runtime must not execute in Groq test.")


class NotReadyORVYNProbe:
    def available(self, model) -> bool:
        return False


class UnusedArtifactVerifier:
    def verify(self, model):
        raise RuntimeError("ORVYN artifact verification is not expected here.")


load_provider_env("groq", override=True)
registration = load_groq_provider_registration()

composition = compose_ai_provider_layer(
    model_registry=InMemoryModelRegistry(),
    orvyn_runtime=UnusedORVYNRuntime(),
    orvyn_runtime_probe=NotReadyORVYNProbe(),
    orvyn_artifact_verifier=UnusedArtifactVerifier(),
    external_providers=(registration,),
)

authorization = AuthorizationResult(
    decision=AuthorizationDecision.ALLOW,
    reason="Interactive Groq test authorized.",
)

history = [
    AIMessage(
        role="system",
        content=(
            "You are ORVYN Assistant, operating through the ORVYN-Assistant "
            "test interface. When asked who you are, identify yourself as "
            "ORVYN Assistant. Do not call yourself ChatGPT. "
            "Answer in Indonesian unless the user requests another language. "
            "Do not claim that you are the local ORVYN model."
        ),
    )
]

print("ORVYN interactive test")
print("Backend : Groq / openai/gpt-oss-120b")
print("Ketik 'keluar' untuk selesai.")
print()

counter = 0

while True:
    try:
        text = input("Kamu  > ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nSelesai.")
        break

    if text.casefold() in {"keluar", "exit", "quit"}:
        print("Selesai.")
        break

    if not text:
        continue

    counter += 1
    now = datetime.now(UTC)

    task = OrchestrationTask(
        task_id=f"interactive-{counter}",
        request_id=f"interactive-request-{counter}",
        role=AIRole.GENERAL,
        objective="Interactive ORVYN provider-layer test.",
        input=(AIMessage(role="user", content=text),),
        constraints=("provider:groq",),
        priority=TaskPriority.NORMAL,
        created_at=now,
        expires_at=now + timedelta(minutes=5),
        requested_capabilities=frozenset({"text.generate"}),
    )

    try:
        decision = composition.router.route(task, authorization)
        provider = composition.registry.create(decision.provider.provider_id)

        history.append(AIMessage(role="user", content=text))

        response = provider.generate(
            AIRequest(
                messages=tuple(history[-21:]),
                max_output_tokens=1024,
            )
        )

        answer = response.content.strip()
        history.append(AIMessage(role="assistant", content=answer))

        print(f"ORVYN > {answer}")
        print(
            f"        [{response.provider} | {response.model} | "
            f"{response.finish_reason}]"
        )
        print()

    except Exception as exc:
        print(f"ERROR > {type(exc).__name__}: {exc}")
        print()
