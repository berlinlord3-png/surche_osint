"""Private Telegram invitations and isolated in-memory sessions."""
from __future__ import annotations
import hashlib
import re
import secrets
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from aiogram import BaseMiddleware

INVITE_RE = re.compile(r"CM-[A-Za-z0-9_-]{24}\Z")
MAX_GUESTS = 50
MAX_INVITES = 100
INVITE_TTL = 86400
GUEST_TTL = 30 * 86400

class AccessStore:
    def __init__(self, conn, owner_id):
        self.conn, self.owner_id = conn, owner_id
        with conn:
            conn.execute("CREATE TABLE IF NOT EXISTS cm_invites (digest TEXT PRIMARY KEY, scope TEXT NOT NULL, expires INTEGER NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS cm_guests (uid INTEGER PRIMARY KEY, scope TEXT NOT NULL, expires INTEGER NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS cm_usage (day TEXT NOT NULL, uid INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(day,uid))")

    @staticmethod
    def now():
        return int(time.time())

    def owner(self, uid):
        return uid == self.owner_id

    def scope(self, uid):
        if self.owner(uid):
            return "owner"
        if uid is None:
            return None
        row=self.conn.execute("SELECT scope FROM cm_guests WHERE uid=? AND expires>?",(uid,self.now())).fetchone()
        return row[0] if row else None

    def allowed(self, uid):
        return self.scope(uid) is not None

    def can_ai(self, uid):
        return self.scope(uid) in {"owner","ai"}

    @staticmethod
    def digest(code):
        return hashlib.sha256(code.encode("ascii")).hexdigest()

    def issue(self, actor, scope="local"):
        if not self.owner(actor) or scope not in {"local","ai"}:
            raise PermissionError("Owner only")
        with self.conn:
            self.conn.execute("DELETE FROM cm_invites WHERE expires<=?",(self.now(),))
            if self.conn.execute("SELECT COUNT(*) FROM cm_invites").fetchone()[0]>=MAX_INVITES:
                raise ValueError("Invite limit")
            code="CM-"+secrets.token_urlsafe(18)
            self.conn.execute("INSERT INTO cm_invites VALUES(?,?,?)",(self.digest(code),scope,self.now()+INVITE_TTL))
        return code

    def redeem(self, uid, code):
        if uid is None or self.owner(uid) or not INVITE_RE.fullmatch(code):
            return False
        if self.allowed(uid):
            return False
        with self.conn:
            self.conn.execute("DELETE FROM cm_guests WHERE expires<=?",(self.now(),))
            if self.conn.execute("SELECT COUNT(*) FROM cm_guests").fetchone()[0]>=MAX_GUESTS:
                return False
            digest=self.digest(code)
            row=self.conn.execute("SELECT scope FROM cm_invites WHERE digest=? AND expires>?",(digest,self.now())).fetchone()
            if not row:
                return False
            if self.conn.execute("DELETE FROM cm_invites WHERE digest=?",(digest,)).rowcount!=1:
                return False
            self.conn.execute("INSERT INTO cm_guests VALUES(?,?,?)",(uid,row[0],self.now()+GUEST_TTL))
            return True

    def guests(self, actor):
        if not self.owner(actor):
            raise PermissionError("Owner only")
        return self.conn.execute("SELECT uid,scope,expires FROM cm_guests WHERE expires>? ORDER BY uid",(self.now(),)).fetchall()

    def revoke(self, actor, uid):
        if not self.owner(actor) or self.owner(uid):
            return False
        with self.conn:
            return self.conn.execute("DELETE FROM cm_guests WHERE uid=?",(uid,)).rowcount==1

    def revoke_codes(self, actor):
        if not self.owner(actor):
            raise PermissionError("Owner only")
        with self.conn:
            return self.conn.execute("DELETE FROM cm_invites").rowcount

    def usage(self, day, uid):
        row=self.conn.execute("SELECT count FROM cm_usage WHERE day=? AND uid=?",(day,uid)).fetchone()
        return row[0] if row else 0

    def reserve(self, day, uid, global_limit, personal_limit):
        if not self.can_ai(uid):
            return False
        with self.conn:
            row=self.conn.execute("SELECT value FROM counter WHERE day=? AND key='requests'",(day,)).fetchone()
            if (row[0] if row else 0)>=global_limit or self.usage(day,uid)>=personal_limit:
                return False
            self.conn.execute("INSERT INTO cm_usage VALUES(?,?,1) ON CONFLICT(day,uid) DO UPDATE SET count=count+1",(day,uid))
            self.conn.execute("INSERT INTO counter VALUES(?,'requests',1) ON CONFLICT(day,key) DO UPDATE SET value=value+1",(day,))
            return True

@dataclass
class Session:
    lang: str = "ku"
    model: str = "pro"
    mode: str = "defense"
    history: list = field(default_factory=list)
    local_tool: str | None = None
    last_report: str | None = None
    busy: bool = False
    generation: int = 0
    consent: bool = False

class Sessions:
    def __init__(self, owner):
        self.owner=owner
        self.current=ContextVar("cybermind_uid",default=owner)
        self.data={owner:Session()}

    def get(self):
        uid=self.current.get()
        # At most 50 active guests. Do not retain denied users' state.
        if uid not in self.data and len(self.data)>=MAX_GUESTS+2:
            for old in tuple(self.data):
                if old!=self.owner and not self.data[old].busy:
                    del self.data[old]
                    break
        return self.data.setdefault(uid,Session())

class SessionField:
    def __init__(self,name):
        self.name=name
    def __get__(self, instance, owner):
        if instance is None:
            return self
        return getattr(instance.sessions.get(),self.name)
    def __set__(self,instance,value):
        setattr(instance.sessions.get(),self.name,value)

class SessionMiddleware(BaseMiddleware):
    def __init__(self, sessions):
        self.sessions=sessions
    async def __call__(self, handler, event, data):
        user=getattr(event,"from_user",None)
        token=self.sessions.current.set(user.id if user else None)
        try:
            return await handler(event,data)
        finally:
            self.sessions.current.reset(token)
