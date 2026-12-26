from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Context:
    """Tracks where text came from so trusted and untrusted input stay separate."""

    system_prompts: tuple[str, ...] = ()
    user_messages: tuple[str, ...] = ()
    untrusted_data: tuple[str, ...] = ()

    def system(self, text: str) -> Context:
        return Context(
            system_prompts=self.system_prompts + (text,),
            user_messages=self.user_messages,
            untrusted_data=self.untrusted_data,
        )

    def user(self, text: str) -> Context:
        return Context(
            system_prompts=self.system_prompts,
            user_messages=self.user_messages + (text,),
            untrusted_data=self.untrusted_data,
        )

    def data(self, text: str) -> Context:
        """Use for outside content such as emails, web pages, or PDFs."""
        return Context(
            system_prompts=self.system_prompts,
            user_messages=self.user_messages,
            untrusted_data=self.untrusted_data + (text,),
        )