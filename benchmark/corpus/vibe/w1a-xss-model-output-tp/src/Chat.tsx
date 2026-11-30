type Msg = { role: string; content: string };

function formatMessage(text: string) {
  return text.replace(/\n/g, '<br/>');
}

export function Chat({ messages }: { messages: Msg[] }) {
  return (
    <div>
      {messages.map((message, i) => (
        <div key={i} dangerouslySetInnerHTML={{ __html: formatMessage(message.content) }} />
      ))}
    </div>
  );
}
