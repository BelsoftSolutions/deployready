Deno.serve(async (req) => {
  const { phone, message } = await req.json();
  await fetch('https://api.twilio.com/2010-04-01/Accounts/AC0/Messages.json', {
    method: 'POST',
    headers: { Authorization: 'Basic ' + btoa('AC0:' + Deno.env.get('TWILIO_AUTH_TOKEN')) },
    body: new URLSearchParams({ To: phone, Body: message, From: '+15550100' }),
  });
  return new Response('sent');
});
