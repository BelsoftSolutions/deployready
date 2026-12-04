import nodemailer from 'nodemailer';
export const transport = nodemailer.createTransport({
  service: 'gmail',
  auth: { user: 'robot@example.com', pass: 'qwzxcvbnmasdfghj' },
});
