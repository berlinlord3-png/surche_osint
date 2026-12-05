import asyncio, os, socket, unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from aiohttp import ClientSession
import bot
from audit import run_audit, TOOLS
from knowledge import PLAYBOOKS

class Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db=bot.Metrics(":memory:")
        self.ai=SimpleNamespace(ask=AsyncMock(return_value=("Defensive reply",{"input_tokens":5,"output_tokens":3})))
        self.cfg=bot.Config("dummy-telegram-secret","dummy-model-secret")
        self.app=bot.CyberMind(self.cfg,self.db,self.ai)
    def tearDown(self):
        self.db.close()
    async def test_owner_id_only(self):
        self.assertEqual(self.cfg.owner_id,5583813672)
        stranger=SimpleNamespace(from_user=SimpleNamespace(id=123),text="hello",answer=AsyncMock())
        await self.app.question(stranger)
        self.assertFalse(self.ai.ask.called)
        self.assertIn("@sura_russ",stranger.answer.call_args.args[0])
        self.assertEqual(self.db.get("denied"),1)
        admin=SimpleNamespace(from_user=SimpleNamespace(id=5583813672),text="hello",answer=AsyncMock())
        self.app.respond=AsyncMock()
        await self.app.question(admin)
        self.app.respond.assert_awaited_once()
        self.assertFalse(hasattr(self.cfg,"owner_key"))
    async def test_admin_menu_locales(self):
        for language in bot.LANGUAGES:
            self.app.lang=language
            self.assertEqual(set(bot.MODE_TITLES[language]),set(bot.MODES))
            self.assertEqual(len(bot.MODES),10)
            self.assertIn("@sura_russ",self.app.home_text())
            self.assertIn("@sura_russ",self.app.t("help_text"))
            self.assertEqual(self.app.main_keyboard().inline_keyboard[-1][0].url,"https://t.me/sura_russ")
            self.assertIn("CYBERMIND | ADMIN",self.app.stat_text())
    async def test_missing_api_key_and_env_token(self):
        with patch.dict(os.environ,{"BOT_TOKEN":"","GEMINI_API_KEY":""}):
            with self.assertRaises(RuntimeError):
                bot.Config.from_env()
        with patch.dict(os.environ,{"BOT_TOKEN":"test-token","GEMINI_API_KEY":""}):
            cfg=bot.Config.from_env()
        self.assertEqual(cfg.token,"test-token")
        app=bot.CyberMind(cfg,self.db,self.ai)
        msg=SimpleNamespace(from_user=SimpleNamespace(id=cfg.owner_id),answer=AsyncMock())
        await app.respond(msg,"SSH hardening")
        self.assertFalse(self.ai.ask.called)
        self.assertIn("GEMINI_API_KEY",msg.answer.call_args.args[0])
        self.assertEqual(self.db.get("requests"),0)
    async def test_api_payload(self):
        class FakeResponse:
            status=200
            async def __aenter__(self):return self
            async def __aexit__(self,*args):return False
            async def json(self):return {"candidates":[{"content":{"parts":[{"text":"Safe training"}]}}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2}}
        class Session:
            def post(self,url,**kwargs):
                assert url=="https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent"
                assert "tools" not in kwargs["json"]
                assert "no credential fields" in kwargs["json"]["systemInstruction"]["parts"][0]["text"]
                assert kwargs["headers"]["x-goog-api-key"]=="dummy-model-secret"
                assert "tools" not in kwargs["json"]
                return FakeResponse()
        result,usage=await bot.GeminiClient(self.cfg,Session()).ask("pro","awareness","ku",[],"Explain phishing detection")
        self.assertEqual(result,"Safe training")
        self.assertEqual(usage,{"input_tokens":3,"output_tokens":2})
    async def test_quota_stops_without_fallback(self):
        class Quota:
            status=429
            async def __aenter__(self): return self
            async def __aexit__(self,*args): return False
        session=SimpleNamespace(post=__import__("unittest.mock",fromlist=["Mock"]).Mock(return_value=Quota()))
        with self.assertRaises(bot.FreeTierLimit):
            await bot.GeminiClient(self.cfg,session).ask("pro","defense","ku",[],"Explain MFA")
        session.post.assert_called_once()

    async def test_no_capture_endpoint(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0)); port=sock.getsockname()[1]
        with patch.dict(os.environ,{"PORT":str(port)}):
            runner=await bot.health_server()
        try:
            async with ClientSession() as client:
                self.assertEqual((await client.get(f"http://127.0.0.1:{port}/healthz")).status,200)
                self.assertEqual((await client.post(f"http://127.0.0.1:{port}/upload",data=b"photo")).status,404)
        finally: await runner.cleanup()
    async def test_secret_redaction_and_chunks(self):
        self.assertNotIn(self.cfg.token,self.app.sanitize(self.cfg.token))
        self.assertNotIn("MY_SECRET",bot.redact("password=MY_SECRET"))
        message="😀"*5000
        self.assertEqual("".join(bot.chunks(message)),message)
        self.assertTrue(all(len(p.encode("utf-16-le"))//2<=3500 for p in bot.chunks(message)))
    async def test_offline_without_api_and_no_provider_call(self):
        cfg=bot.Config("dummy-telegram-secret","")
        app=bot.CyberMind(cfg,self.db,self.ai)
        app.local_tool="secrets"
        msg=SimpleNamespace(from_user=SimpleNamespace(id=cfg.owner_id),text='password="fictional-test-value"',answer=AsyncMock(),answer_document=AsyncMock())
        await app.question(msg)
        self.ai.ask.assert_not_called()
        self.assertNotIn("fictional-test-value",app.last_report)
        self.assertIn("SEC-06",app.last_report)
        self.assertEqual(self.db.get("local_audits"),1)
        await app.report(msg)
        msg.answer_document.assert_awaited_once()
        app.clear()
        self.assertIsNone(app.last_report)

    async def test_offline_denial(self):
        self.app.local_tool="python"
        stranger=SimpleNamespace(from_user=SimpleNamespace(id=777),text="eval('1')",answer=AsyncMock(),answer_document=AsyncMock())
        await self.app.question(stranger)
        await self.app.report(stranger)
        self.assertIsNone(self.app.last_report)
        self.assertEqual(self.db.get("local_audits"),0)
        stranger.answer_document.assert_not_called()

    async def test_offline_file_not_sent_to_ai(self):
        self.app.local_tool="docker"
        msg=SimpleNamespace(from_user=SimpleNamespace(id=self.cfg.owner_id),document=SimpleNamespace(file_name="Dockerfile",file_size=24),answer=AsyncMock(),caption=None)
        async def download(doc,destination):
            destination.write(b"FROM alpine:latest")
        await self.app.file(msg,SimpleNamespace(download=download))
        self.ai.ask.assert_not_called()
        self.assertIn("DOCKER-01",self.app.last_report)

    async def test_file_mode_change_discarded(self):
        self.app.local_tool="secrets"
        msg=SimpleNamespace(from_user=SimpleNamespace(id=self.cfg.owner_id),document=SimpleNamespace(file_name="config.txt",file_size=40),answer=AsyncMock(),caption=None)
        async def download(doc,destination):
            destination.write(b'password="fictional-test-value"')
            self.app.local_tool=None
            self.app.clear()
        await self.app.file(msg,SimpleNamespace(download=download))
        self.ai.ask.assert_not_called()
        self.assertIsNone(self.app.last_report)

    async def test_tool_labels_and_guides(self):
        for lang in bot.LANGUAGES:
            self.app.lang=lang
            self.assertEqual(set(bot.TOOL_LABELS[lang]),set(TOOLS))
            self.assertEqual(len(self.app.tools_keyboard().inline_keyboard),len(TOOLS)+1)
            for guide in PLAYBOOKS.values():
                self.assertIn("Verification:",guide.render(lang))

class AuditTests(unittest.TestCase):
    def codes(self,tool,text):
        return {f.code for f in run_audit(tool,text).findings}

    def test_python_ast(self):
        self.assertIn("PY-03",self.codes("python","import subprocess as sp\nsp.run('echo test', shell=True)"))
        self.assertIn("PY-02",self.codes("python","from pickle import loads\nloads(b'test')"))
        self.assertNotIn("PY-01",self.codes("python","# eval('2')\nprint('eval')"))
        self.assertIn("PY-00",self.codes("python","not valid ("))
        self.assertIn("PY-05",self.codes("python","import yaml\nyaml.load('example')"))

    def test_headers(self):
        report=run_audit("headers","HTTP/1.1 200 OK\nSet-Cookie: sid=fictional-cookie")
        self.assertIn("HTTP-08",{f.code for f in report.findings})
        self.assertIn("HTTP-09",{f.code for f in report.findings})
        self.assertNotIn("fictional-cookie",report.markdown())

    def test_ssh(self):
        self.assertIn("SSH-01",self.codes("ssh","PermitRootLogin yes"))
        self.assertIn("SSH-03",self.codes("ssh","PermitEmptyPasswords=yes"))
        self.assertNotIn("SSH-01",self.codes("ssh","PermitRootLogin no"))
        self.assertNotIn("SSH-01",self.codes("ssh","# PermitRootLogin yes"))

    def test_logs(self):
        token="fictional-log-identity"
        report=run_audit("logs",("Failed password for "+token+"\n")*6)
        self.assertEqual(report.counts["MEDIUM"],1)
        self.assertNotIn(token,report.markdown())

    def test_docker(self):
        self.assertTrue({"DOCKER-01","DOCKER-04"}<=self.codes("docker","FROM alpine:latest"))
        self.assertNotIn("DOCKER-04",self.codes("docker","FROM alpine:3.20\nUSER 10001"))
        self.assertIn("DOCKER-05",self.codes("docker","FROM alpine:3.20\nUSER root"))

    def test_json(self):
        self.assertIn("JSON-02",self.codes("json",'{"a":1,"a":2}'))
        self.assertIn("JSON-01",self.codes("json",'{"value":NaN}'))
        self.assertEqual(self.codes("json",'{"a":1}'),set())

    def test_fingerprint(self):
        self.assertEqual(run_audit("fingerprint","hello").digest,"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        self.assertEqual(run_audit("fingerprint","hello").size,5)

    def test_validation_limits(self):
        for content in ("","x"*80001,"a\x00b"):
            with self.assertRaises(ValueError):
                run_audit("python",content)
        with self.assertRaises(ValueError):
            run_audit("not_real","test")
        report=run_audit("secrets",('password="fictional-value"\n')*100)
        self.assertEqual(len(report.findings),80)
        self.assertEqual(report.omitted,20)

class EliteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db=bot.Metrics(":memory:")
        self.cfg=bot.Config("test-token","gemini-test",groq_key="groq-test")
        self.ai=SimpleNamespace(ask=AsyncMock(return_value=("Answer",{})))
        self.app=bot.CyberMind(self.cfg,self.db,self.ai)
        self.owner=self.cfg.owner_id
    def tearDown(self):
        self.db.close()
    def invite_guest(self,uid=123,scope="local"):
        code=self.app.gate.issue(self.owner,scope)
        self.assertTrue(self.app.gate.redeem(uid,code))
        return code
    def test_invites_are_single_use_hash_only(self):
        code=self.invite_guest()
        self.assertFalse(self.app.gate.redeem(321,code))
        self.assertTrue(self.app.gate.allowed(123))
        self.assertFalse(self.app.gate.can_ai(123))
        new_code=self.app.gate.issue(self.owner,"ai")
        active=self.db.conn.execute("SELECT digest FROM cm_invites").fetchall()
        self.assertNotIn(new_code,str(active))
        self.assertEqual(len(active[0][0]),64)
        with self.assertRaises(PermissionError):
            self.app.gate.issue(123)
        self.assertFalse(self.app.gate.revoke(123,123))
        self.assertTrue(self.app.gate.revoke(self.owner,123))
        self.assertFalse(self.app.gate.allowed(123))

    def test_expiry_and_invalid_codes(self):
        code=self.app.gate.issue(self.owner)
        self.db.conn.execute("UPDATE cm_invites SET expires=0")
        self.assertFalse(self.app.gate.redeem(123,code))
        self.assertFalse(self.app.gate.redeem(123,"bad"))
        self.invite_guest()
        self.db.conn.execute("UPDATE cm_guests SET expires=0")
        self.assertFalse(self.app.gate.allowed(123))

    def test_global_and_guest_quotas(self):
        self.invite_guest(123,"ai")
        self.invite_guest(321,"ai")
        d=self.db.today()
        self.assertTrue(self.app.gate.reserve(d,123,3,2))
        self.assertTrue(self.app.gate.reserve(d,123,3,2))
        self.assertFalse(self.app.gate.reserve(d,123,3,2))
        self.assertTrue(self.app.gate.reserve(d,321,3,2))
        self.assertFalse(self.app.gate.reserve(d,self.owner,3,3))
        self.assertEqual(self.db.get("requests"),3)

    async def test_middleware_isolates_concurrent_sessions(self):
        from access import SessionMiddleware
        self.invite_guest(123)
        mw=SessionMiddleware(self.app.sessions)
        ready=asyncio.Event()
        async def owner_task(event,data):
            self.app.history=[{"content":"OWNER-MEMORY"}]
            self.app.last_report="OWNER-REPORT"
            await ready.wait()
            self.assertEqual(self.app.last_report,"OWNER-REPORT")
            self.assertEqual(self.app.history[0]["content"],"OWNER-MEMORY")
        async def guest_task(event,data):
            self.assertIsNone(self.app.last_report)
            self.assertEqual(self.app.history,[])
            self.app.last_report="GUEST-REPORT"
            self.app.lang="ar"
            self.assertFalse(self.app.owner())
            self.assertNotIn("setup",str(self.app.main_keyboard()))
            ready.set()
        await asyncio.gather(
            mw(owner_task,SimpleNamespace(from_user=SimpleNamespace(id=self.owner)),{}),
            mw(guest_task,SimpleNamespace(from_user=SimpleNamespace(id=123)),{}))
        self.assertEqual(self.app.lang,"ku")
        self.assertEqual(self.app.last_report,"OWNER-REPORT")

    async def test_dispatcher_invitation_and_admin_denial(self):
        from aiogram import Bot,Dispatcher
        from aiogram.types import Update,Message,Chat,User
        from datetime import datetime,timezone
        dp=Dispatcher();dp.include_router(self.app.router)
        fake=Bot("123456:FAKE_TEST_TOKEN_NOT_REAL_12345678")
        code=self.app.gate.issue(self.owner)
        n=0
        async def send(uid,text):
            nonlocal n
            n+=1
            await dp.feed_update(fake,Update(update_id=n,message=Message(
                message_id=n,date=datetime.now(timezone.utc),
                chat=Chat(id=uid,type="private"),
                from_user=User(id=uid,is_bot=False,first_name="Test"),text=text)))
        try:
            with patch.object(Message,"answer",new=AsyncMock()) as ans,patch.object(Message,"delete",new=AsyncMock()):
                await send(123,"/join "+code)
                self.assertTrue(self.app.gate.allowed(123))
                await send(123,"/invite")
                self.assertIn("@sura_russ",ans.call_args.args[0])
                await send(123,"/setup")
                self.assertIn("@sura_russ",ans.call_args.args[0])
                await send(123,"/stats")
                self.assertNotIn("Authorized users",ans.call_args.args[0])
                await send(self.owner,"/start")
                self.assertIn("سەرۆک",ans.call_args.args[0])
                await send(self.owner,"/invite")
                self.assertIn("/join CM-",ans.call_args.args[0])
        finally:
            await fake.session.close()

    async def test_local_guest_cannot_call_ai(self):
        self.invite_guest(123)
        from access import SessionMiddleware
        msg=SimpleNamespace(from_user=SimpleNamespace(id=123),text="Explain SSH security",answer=AsyncMock())
        async def run(event,data):
            await self.app.question(event)
        await SessionMiddleware(self.app.sessions)(run,msg,{})
        self.ai.ask.assert_not_called()
        self.assertEqual(self.db.get("requests"),0)

    async def test_ai_consent_before_request(self):
        msg=SimpleNamespace(from_user=SimpleNamespace(id=self.owner),answer=AsyncMock())
        await self.app.respond(msg,"Explain SSH hardening")
        self.ai.ask.assert_not_called()
        self.assertEqual(self.db.get("requests"),0)
        self.assertIn("Gemini",msg.answer.call_args.args[0])

    async def test_groq_payload_and_limits(self):
        class FakeResponse:
            status=200
            async def __aenter__(self):return self
            async def __aexit__(self,*args):return False
            async def json(self):
                return {"choices":[{"message":{"content":"Safe answer","reasoning":"not shown"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}
        class FakeSession:
            def post(self,url,**kwargs):
                assert url=="https://api.groq.com/openai/v1/chat/completions"
                assert kwargs["json"]["model"]=="openai/gpt-oss-120b"
                assert "tools" not in kwargs["json"]
                assert "no credential fields" in kwargs["json"]["messages"][0]["content"]
                return FakeResponse()
        answer,usage=await bot.GeminiClient(self.cfg,FakeSession()).ask("g120","review","ku",[],"Explain secure coding")
        self.assertEqual(answer,"Safe answer")
        self.assertEqual(usage,{"input_tokens":3,"output_tokens":2})
        self.assertNotIn(self.cfg.groq_key,self.app.setup_text())
        self.assertNotIn(self.cfg.api_key,self.app.setup_text())
        self.assertTrue(any("youtube.com/watch?v=" in (button.url or "") for row in self.app.setup_keyboard().inline_keyboard for button in row))

if __name__=="__main__":unittest.main()

