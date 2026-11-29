export default function PrivacyPolicy() {
  return (
    <div className="max-w-3xl mx-auto py-12 px-4">
      <div
        className="prose prose-sm max-w-none"
        dangerouslySetInnerHTML={{
          __html: `
        <h1>Privacy Policy</h1>
        <h2>1. What we collect</h2>
        <p>We store the message body and any input you send through the contact form only to answer you. Requests are deleted after 90 days.</p>
        <h2>2. How we use it</h2>
        <p>We store the message body and any input you send through the contact form only to answer you. Requests are deleted after 90 days.</p>
        <h2>3. Cookies</h2>
        <p>We store the message body and any input you send through the contact form only to answer you. Requests are deleted after 90 days.</p>
        <h2>4. Your rights</h2>
        <p>We store the message body and any input you send through the contact form only to answer you. Requests are deleted after 90 days.</p>
        <h2>5. Contact</h2>
        <p>We store the message body and any input you send through the contact form only to answer you. Requests are deleted after 90 days.</p>
      `,
        }}
      />
    </div>
  );
}

export function renderError(el: HTMLElement, e: Error) {
  el.innerHTML = '<p class="error-message">Could not load. ' + escapeHtml(String(e.message)) + '</p>';
}

function escapeHtml(s: string) {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
