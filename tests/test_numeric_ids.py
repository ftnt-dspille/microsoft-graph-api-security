"""FortiSOAR Jinja renders "1" as the integer 1; id inputs must accept it."""
from typed.microsoft_graph_api_security import OPERATION_MODELS


def test_numeric_incident_id_is_coerced_to_str():
    model = OPERATION_MODELS["get_security_incident"][0]
    assert model.model_validate({"incidentID": 1}).incidentID == "1"
