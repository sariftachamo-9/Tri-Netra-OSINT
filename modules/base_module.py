from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional

class BaseModule(ABC):
    """Abstract Base Class for all OSINT modules"""

    def __init__(self, module_id: str, name: str, description: str, supported_inputs: List[str]):
        self.module_id = module_id
        self.name = name
        self.description = description
        self.supported_inputs = supported_inputs

    def supports(self, input_type: str) -> bool:
        """Check if module supports given input type"""
        return "*" in self.supported_inputs or input_type in self.supported_inputs

    @abstractmethod
    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        """
        Execute OSINT module asynchronously

        Returns:
            Dict with keys:
            - status: "success" or "error"
            - findings: List[Dict]
            - entities: List[Dict]
            - relationships: List[Dict]
            - error: Optional error message
        """
        pass
