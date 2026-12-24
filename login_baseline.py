"""Fit an explainable login-hour profile from reviewed historical logins."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Profile:
    hours: frozenset
    trained_through: datetime


def fit_profiles(logins, minimum=12):
    history = defaultdict(set)
    for login in logins:
        if login.status == "success":
            history[login.host, login.user.casefold()].add(login.time)
    return {key: Profile(frozenset(timestamp.hour for timestamp in dates), max(dates))
            for key, dates in history.items() if len(dates) >= minimum}
