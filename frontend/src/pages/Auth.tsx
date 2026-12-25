import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router";
import { Logo } from "../components/Layout";
import { Button, ErrorNote, Field, Input } from "../components/ui";
import { api } from "../lib/api";
import { useSession } from "../lib/session";

export function AuthPage({ mode }: { mode: "login" | "register" }) {
  const { status, signIn, signOut, me } = useSession();
  const [params] = useSearchParams();
  const navigate = useNavigate();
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
  return (
    <Frame title={register ? (invite ? "Join your team" : "Create your organization") : "Sign in"}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); submit.mutate(new FormData(e.currentTarget)); }}>
        <ErrorNote error={submit.error} />
        {register && <Field label="Full name">{(id) => <Input id={id} name="full_name" autoComplete="name" required maxLength={120} />}</Field>}
        {register && !invite && <Field label="Organization">{(id) => <Input id={id} name="organization_name" autoComplete="organization" required maxLength={120} />}</Field>}
        <Field label="E-mail">{(id) => <Input id={id} name="email" type="email" autoComplete="email" required />}</Field>
        <Field label="Password" hint={register && "At least 12 characters."}>{(id, hint) => (
          <Input id={id} name="password" type="password" required minLength={register ? 12 : 1} maxLength={128}
            aria-describedby={hint} autoComplete={register ? "new-password" : "current-password"} />)}</Field>
        <Button type="submit" variant="primary" className="w-full" busy={submit.isPending}>{register ? "Create account" : "Sign in"}</Button>
      </form>
      <p className="text-muted">{register ? "Already have an account? " : "New to Sentinel? "}
        <Link className="font-medium link" to={register ? "/login" : "/register"}>{register ? "Sign in" : "Create an account"}</Link></p>
    </Frame>
  );
}

function Frame({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <main className="mx-auto flex min-h-dvh max-w-sm flex-col justify-center gap-6 px-4 py-10">
      <Logo />
      <div className="space-y-5 rounded-lg border bg-surface p-6"><h1>{title}</h1>{children}</div>
      <p className="text-xs text-muted">Sentinel analyzes logs you import. It does not scan or contact other systems.</p>
    </main>
  );
}
