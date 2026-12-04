import { getFirestore, addDoc, collection } from 'firebase/firestore';

const db = getFirestore();
export const saveNote = (note: { title: string }) => addDoc(collection(db, 'notes'), note);
