// Single source of truth for picture, mix and checks. 96 BPM, beat 0.625 s, bar 2.5 s.
export const DUR = 58, BEAT = 0.625, BAR = 2.5;
export const TL = {
  TITLE_IN: 0.6, TITLE_OUT: 3.3,
  BANK: 3.1, PHONE: 3.9, ROUTE: [6.0, 9.0], PLAT: 7.4, BAY: 8.0, SEND: 9.2,
  CUT1: 10.6, GATES: [12.7, 14.2, 15.1], STAMP: 16.9,
  TELCO: [18.6, 19.3, 20.0], PLUGS: [21.4, 21.9, 22.4],
  SEND_A: 22.4, SEND_B: 22.6, SEND_C: 28.4,
  ARR: 25.0, RET_A: 25.4, LAND_A: 27.4, GARBLE0: 25.6, GARBLE1: 29.0,
  TIMER0: 31.0, TIMER1: 33.0, AMBER: 33.5, FALSE: 36.0,
  CUT2: 39.2, SIGNALS: [40.6, 42.45, 43.5, 44.45, 45.55, 46.7, 47.5, 47.9],
  PULL: 48.4, TITLE2: 49.6, LEGEND: 51.0,
};
// subtitle hold = max(1.8 s, speech + 0.6 s); t0 = voice start
export const SUBS = [
  { id: 'L1', t0: 4.4, t1: 10.1, text: 'A bank has one question about a phone number: was the SIM just swapped?' },
  { id: 'L2', t0: 10.2, t1: 13.4, text: 'Every question passes three checks:' },
  { id: 'L2', t0: 12.6, t1: 16.0, text: 'a certificate, a short-lived token, and a signature.' },
  { id: 'L3', t0: 16.1, t1: 18.0, text: 'And it carries consent.' },
  { id: 'L4', t0: 18.0, t1: 21.8, text: 'Behind the API, three telcos speak three different languages.' },
  { id: 'L4', t0: 22.7, t1: 25.1, text: 'The platform speaks each one.' },
  { id: 'L5', t0: 25.2, t1: 28.7, text: 'A clear answer comes back true or false.' },
  { id: 'L6', t0: 28.8, t1: 31.2, text: 'A garbled one, or silence,' },
  { id: 'L7', t0: 33.9, t1: 35.7, text: 'comes back unavailable.' },
  { id: 'L7', t0: 35.8, t1: 39.0, text: 'False only ever means an explicit no.' },
  { id: 'L8', t0: 40.0, t1: 44.2, text: 'Eight signals: SIM swap, device swap, call forwarding,' },
  { id: 'L8', t0: 44.3, t1: 49.2, text: 'identity match, number recycling, line tenure, location, roaming.' },
  { id: 'L9', t0: 49.4, t1: 51.5, text: 'Unknown is not safe.' },
];
