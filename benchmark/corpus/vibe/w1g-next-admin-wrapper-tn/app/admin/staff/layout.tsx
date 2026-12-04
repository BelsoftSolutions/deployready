export default function Layout({ children }: { children: React.ReactNode }) {
  return <AuthGuard role="admin">{children}</AuthGuard>;
}
