from __future__ import annotations

from abc import ABC, abstractmethod

from email_model import EmailMessageData
from analysis_model import AnalyzerResult


class Analyzer(ABC):
    """
    Bazowa klasa dla wszystkich analyzerów.
    Każdy analyzer dostaje EmailMessageData i zwraca AnalyzerResult.
    """

    name: str = "base"

    @abstractmethod
    def analyze(self, email: EmailMessageData) -> AnalyzerResult:
        raise NotImplementedError
