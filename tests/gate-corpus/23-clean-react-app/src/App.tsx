import { useState } from "react";

export default function App() {
  const [name, setName] = useState("");
  return (
    <main>
      <input value={name} onChange={(e) => setName(e.target.value)} />
      <p>Hello, {name}</p>
    </main>
  );
}
