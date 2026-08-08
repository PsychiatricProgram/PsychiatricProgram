from __future__ import annotations

from copy import deepcopy

PSYCHIATRIC_TEMPLATES: dict[str, dict] = {
    "comprehensive_psychiatric_evaluation": {
        "template_key": "comprehensive_psychiatric_evaluation",
        "sections": {
            "chief_concern": "",
            "hpi": "",
            "past_psychiatric_history": "",
            "medical_history": "",
            "substance_use_history": "",
            "trauma_history": "",
            "family_psychiatric_history": "",
            "social_history": "",
            "mental_status_exam": {
                "appearance": "",
                "behavior": "",
                "speech": "",
                "mood": "",
                "affect": "",
                "thought_process": "",
                "thought_content": "",
                "perception": "",
                "insight": "",
                "judgment": "",
            },
            "risk_assessment": {
                "suicide_risk": "",
                "violence_risk": "",
                "protective_factors": "",
            },
            "assessment": "",
            "plan": "",
        },
    },
    "medication_management_follow_up": {
        "template_key": "medication_management_follow_up",
        "sections": {
            "interim_history": "",
            "symptom_response": "",
            "medication_adherence": "",
            "side_effects": "",
            "sleep": "",
            "risk_review": "",
            "diagnostic_impression": "",
            "medication_plan": "",
            "follow_up_plan": "",
        },
    },
    "psychotherapy_progress_note": {
        "template_key": "psychotherapy_progress_note",
        "sections": {
            "session_focus": "",
            "interventions": "",
            "patient_response": "",
            "risk_update": "",
            "homework": "",
            "next_steps": "",
        },
    },
}


def list_templates() -> list[dict]:
    return [{"template_key": key} for key in sorted(PSYCHIATRIC_TEMPLATES.keys())]


def get_template(template_key: str) -> dict:
    if template_key not in PSYCHIATRIC_TEMPLATES:
        raise KeyError(template_key)
    return deepcopy(PSYCHIATRIC_TEMPLATES[template_key])
