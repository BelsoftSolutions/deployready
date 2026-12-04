export default function Page() {
  return (
    <ProtectedRoute allow={['admin']}>
      <form />
    </ProtectedRoute>
  );
}
