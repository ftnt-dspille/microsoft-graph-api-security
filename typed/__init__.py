"""Typed output models for the microsoft-graph-api-security-v2 connector.

``OPERATION_MODELS`` is the contract the fsr-playbooks framework loads
(``fsr_playbooks.connectors.contract.load_operation_models``): it maps each
registered operation to its output model. Every value here is a bare output
model, so no operation has an input model.
"""
from .microsoft_graph_api_security import (
    OPERATION_MODELS as _API_SECURITY_OPERATION_MODELS,
)

OPERATION_MODELS = dict(_API_SECURITY_OPERATION_MODELS)

__all__ = ["OPERATION_MODELS"]
