import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { Link, Navigate, useLocation, useNavigate, useSearchParams } from "react-router";
import { Logo } from "../components/Layout";
import { Button, ErrorNote, Field, Input } from "../components/ui";
import { api } from "../lib/api";
import { useSession } from "../lib/session";

export function AuthPage({ mode }: { mode: "login" | "register" }) {
  const { status, signIn, signOut, me } = useSession();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const { state } = useLocation();
  const [invite] = useState(() => {
    // Invitation tokens arrive in the fragment, which browsers do not send to servers.
    const token = new URLSearchParams(location.hash.slice(1)).get("invite");
    if (token) sessionStorage.setItem("sentinel-invite", token);
    return sessionStorage.getItem("sentinel-invite");
  });
  const done = () => { sessionStorage.removeItem("sentinel-invite"); };
  const submit = useMutation({
    mutationFn: async (f: FormData) => {
      const text = (k: string) => String(f.get(k) ?? "");
      const body = { email: text("email"), password: text("password") };
      if (mode === "login") {
        await signIn("login", body);
        if (invite) await api.post(`/api/invitations/${invite}/accept`);
      } else {
        await signIn("register", { ...body, full_name: text("full_name"),
          ...(invite ? { invitation_token: invite } : { organization_name: text("organization_name") }) });
      }
      done();
    },
    onSuccess: () => navigate(params.get("next")?.startsWith("/w/") ? params.get("next")! : "/", { replace: true }),
  });
  const accept = useMutation({ mutationFn: () => api.post(`/api/invitations/${invite}/accept`),
    onSuccess: () => { done(); location.assign("/"); } });

  if (status === "signed-in" && !submit.isPending && !submit.isError) {
    if (!invite) return <Navigate to="/" replace />;
    return (
      <Frame title="Join an organization">
        <p>You are signed in as {me!.user.email}. Accept the invitation with this account?</p>
        <ErrorNote error={accept.error} />
        <div className="flex gap-2">
          <Button variant="primary" busy={accept.isPending} onClick={() => accept.mutate()}>Accept invitation</Button>
          <Button onClick={signOut}>Use another account</Button>
        </div>
      </Frame>
    );
  }
  const register = mode === "register";
  const notice = (state as { notice?: string } | null)?.notice;
  return (
    <Frame title={register ? (invite ? "Join your team" : "Create your organization") : "Sign in"}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); submit.mutate(new FormData(e.currentTarget)); }}>
        {notice && !submit.error && <p role="status" className="rounded-md border p-3">{notice}</p>}
        <ErrorNote error={submit.error} />
        {register && <Field label="Full name">{(id) => <Input id={id} name="full_name" autoComplete="name" required maxLength={120} />}</Field>}
        {register && !invite && <Field label="Organization">{(id) => <Input id={id} name="organization_name" autoComplete="organization" required maxLength={120} />}</Field>}
        <Field label="E-mail">{(id) => <Input id={id} name="email" type="email" autoComplete="email" required />}</Field>
        <Field label="Password" hint={register && "At least 12 characters."}>{(id, hint) => (
          <Input id={id} name="password" type="password" required minLength={register ? 12 : 1} maxLength={128}
            aria-describedby={hint} autoComplete={register ? "new-password" : "current-password"} />)}</Field>
        {!register && <p><Link className="font-medium link" to="/forgot-password">Forgot password?</Link></p>}
        <Button type="submit" variant="primary" className="w-full" busy={submit.isPending}>{register ? "Create account" : "Sign in"}</Button>
      </form>
      <p className="text-muted">{register ? "Already have an account? " : "New to Sentinel? "}
        <Link className="font-medium link" to={register ? "/login" : "/register"}>{register ? "Sign in" : "Create an account"}</Link></p>
    </Frame>
  );
}

export function ForgotPasswordPage() {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [sentTo, setSentTo] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const request = useMutation({
    mutationFn: (address: string) => api.post("/api/auth/password/forgot", { email: address }),
    onSuccess: (_, address) => { setSentTo(address); setCode(""); reset.reset(); },
  });
  const reset = useMutation({
    mutationFn: (password: string) => api.post("/api/auth/password/reset", { email: sentTo, code, new_password: password }),
    onSuccess: () => navigate("/login", { replace: true, state: { notice: "Your password has been changed. Sign in with the new one." } }),
  });
  const back = <p className="text-muted"><Link className="font-medium link" to="/login">Back to sign in</Link></p>;

  if (!sentTo) {
    return (
      <Frame title="Forgot password">
        <p>Enter the e-mail address of your account. We will send you a verification code.</p>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); request.mutate(email.trim()); }}>
          <ErrorNote error={request.error} />
          <Field label="E-mail">{(id) => <Input id={id} type="email" autoComplete="email" required autoFocus value={email}
            onChange={(e) => setEmail(e.target.value)} />}</Field>
          <Button type="submit" variant="primary" className="w-full" busy={request.isPending}>Send code</Button>
        </form>
        {back}
      </Frame>
    );
  }
  return (
    <Frame title="Enter the code">
      <p role="status">If <strong className="break-all">{sentTo}</strong> has an account, a 6-digit code is on its way. It is
        valid for 10 minutes. Check your spam folder too.</p>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); reset.mutate(String(new FormData(e.currentTarget).get("password") ?? "")); }}>
        <ErrorNote error={reset.error ?? request.error} />
        <Field label="Verification code">{(id) => <Input id={id} inputMode="numeric" autoComplete="one-time-code" required autoFocus
          pattern="[0-9]{6}" title="The 6 digits from the e-mail" value={code}
          onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} />}</Field>
        <Field label="New password" hint="At least 12 characters.">{(id, hint) => <Input id={id} name="password" type="password"
          autoComplete="new-password" required minLength={12} maxLength={128} aria-describedby={hint} />}</Field>
        <Button type="submit" variant="primary" className="w-full" busy={reset.isPending}>Change password</Button>
      </form>
      <div className="flex flex-wrap gap-2">
        <Button busy={request.isPending} onClick={() => request.mutate(sentTo)}>Send a new code</Button>
        <Button onClick={() => { setSentTo(null); request.reset(); reset.reset(); }}>Use another e-mail</Button>
      </div>
      {back}
    </Frame>
  );
}

function Frame({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="glow">
      <main className="mx-auto flex min-h-dvh max-w-sm flex-col justify-center gap-6 px-4 py-10">
        <Logo />
        <div className="space-y-5 rounded-xl border bg-surface p-6 shadow-xl shadow-accent/10"><h1>{title}</h1>{children}</div>
        <p className="text-xs text-muted">Sentinel analyzes logs you import. It does not scan or contact other systems.</p>
      </main>
    </div>
  );
}
