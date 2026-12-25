from sqlalchemy.orm import Session

from app.detection.engine import seed_rules
from app.models import Membership, Organization, User, Workspace
from app.services.notifications import DEFAULT_ORG_SETTINGS


def create_organization(db: Session, name: str, owner: User) -> Organization:
    org = Organization(name=name, settings=dict(DEFAULT_ORG_SETTINGS))
    db.add(org)
    db.flush()
    db.add(Membership(user_id=owner.id, org_id=org.id, role="admin"))
    db.add(Workspace(org_id=org.id, name="Default", description="Created with the organization"))
    seed_rules(db, org.id)
    db.flush()
    return org
