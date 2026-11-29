export default function Thanks({ searchParams }: { searchParams: { session_id?: string } }) {
  return <p>Thanks for your order. Reference: {searchParams.session_id}. Your access is activated when payment is confirmed.</p>;
}
