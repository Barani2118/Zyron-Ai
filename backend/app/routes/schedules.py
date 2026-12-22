"""Scheduled monitoring REST endpoints."""

from flask import Blueprint, g

from ..security.authentication import login_required
from ..security.input_validation import get_json_body
from ..services import schedule_service
from ..utils.responses import success_response

schedules_bp = Blueprint("schedules", __name__, url_prefix="/api/schedules")


@schedules_bp.get("")
@login_required
def list_schedules():
    return success_response({"schedules": schedule_service.list_schedules(g.current_user.id)})


@schedules_bp.post("")
@login_required
def create_schedule():
    body = get_json_body()
    sched = schedule_service.create_schedule(g.current_user.id, body)
    return success_response({"schedule": sched.to_dict()}, message="Monitoring schedule created.", status_code=201)


@schedules_bp.put("/<int:schedule_id>")
@login_required
def update_schedule(schedule_id: int):
    body = get_json_body()
    sched = schedule_service.update_schedule(g.current_user.id, schedule_id, body)
    return success_response({"schedule": sched.to_dict()}, message="Schedule updated.")


@schedules_bp.delete("/<int:schedule_id>")
@login_required
def delete_schedule(schedule_id: int):
    schedule_service.delete_schedule(g.current_user.id, schedule_id)
    return success_response({"deleted": True}, message="Schedule deleted.")


@schedules_bp.post("/<int:schedule_id>/enable")
@login_required
def enable_schedule(schedule_id: int):
    sched = schedule_service.set_schedule_enabled(g.current_user.id, schedule_id, True)
    return success_response({"schedule": sched.to_dict()}, message="Schedule enabled.")


@schedules_bp.post("/<int:schedule_id>/disable")
@login_required
def disable_schedule(schedule_id: int):
    sched = schedule_service.set_schedule_enabled(g.current_user.id, schedule_id, False)
    return success_response({"schedule": sched.to_dict()}, message="Schedule disabled.")
