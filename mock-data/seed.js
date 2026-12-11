// Idempotent mock data seed script for local development.
// Run via: mongosh mongodb://mongo:27017/lts-booking /seed.js

if (db.users.countDocuments() > 0 || db.courts.countDocuments() > 0) {
  print("Database already contains data, skipping mock seed.");
  quit(0);
}

print("Seeding lts-booking development database...");

// Pre-computed bcrypt hashes (cost 10, compatible with Go's bcrypt.CompareHashAndPassword)
// owner123
const OWNER_HASH = "$2a$10$Gp.z8qNtZOA2hn2wmxukCuD/IE8c.p4bGMU6gkVhep5WkT4szGK96";
// admin123
const ADMIN_HASH = "$2a$10$L8Zbiezaq/X7YWwIllqLWeUd/R.xePKGXQru.6GuHbsXGSnlvrDvS";
// password123
const USER_HASH = "$2a$10$maNVPc7o9Kr4ceGspCu3CukiEQ1s.QY2EAS6ma/fmMrCJnYiy8qzS";

function dateAt(dayOffset, hour, minute) {
  const now = new Date();
  return new Date(
    now.getFullYear(),
    now.getMonth(),
    now.getDate() + dayOffset,
    hour,
    minute || 0,
    0,
    0,
  );
}

// 1. Settings
db.settings.insertOne({
  _id: ObjectId(),
  open_registration: true,
  public_calendar: false,
  groups: ["Sisäkentät", "Ulkokentät", "Padel"],
  help_text: [
    "Tervetuloa Lappeenrannan Tennisseuran ajanvarausjärjestelmään!",
    "",
    "Ohjeet:",
    "1. Selaa vapaita vuoroja Kalenteri-näkymässä valitsemalla kategoria ja päivämäärä.",
    "2. Kirjaudu sisään tai rekisteröi uusi käyttäjätunnus varataksesi vuoron.",
    "3. Täydennä yhteystietosi Omat tiedot -sivulla ennen ensimmäistä varausta.",
    "4. Voit tarkastella ja peruuttaa omia varauksiasi Omat varaukset -sivulla.",
    "",
    "Kehitysympäristön testitunnukset:",
    "- Omistaja: owner / owner123",
    "- Pääkäyttäjä: admin / admin123",
    "- Käyttäjä: matti / password123",
    "- Käyttäjä: liisa / password123",
    "- Puutteelliset tiedot: pekka / password123",
    "- Lukittu tili: vanha / password123",
  ].join("\n"),
  user_details: [
    {
      name: "Jäsenyystyyppi",
      type: 1,
      options: ["Aikuisjäsen", "Juniorijäsen", "Ei jäsen"],
      dependency: null,
      unique: false,
      restricted: false,
    },
    {
      name: "Jäsennumero",
      type: 0,
      options: [],
      dependency: {
        name: "Jäsenyystyyppi",
        value: "Aikuisjäsen",
      },
      unique: true,
      restricted: false,
    },
    {
      name: "Avainkortin numero",
      type: 0,
      options: [],
      dependency: null,
      unique: true,
      restricted: true,
    },
  ],
});

// 2. Users
db.users.insertMany([
  {
    username: "owner",
    name: "Seuran Omistaja",
    email: "owner@lts.fi",
    street_address: "Tenniskatu 1",
    postal_code: "53100",
    phone_number: "040 100 0001",
    lts_member: true,
    level: "owner",
    password: OWNER_HASH,
    created_at: dateAt(-95, 9, 0),
    disabled: false,
    custom: [
      { name: "Jäsenyystyyppi", value: "Aikuisjäsen" },
      { name: "Jäsennumero", value: "LTS-000" },
      { name: "Avainkortin numero", value: "KEY-000" },
    ],
  },
  {
    username: "admin",
    name: "Ylläpitäjä",
    email: "admin@lts.fi",
    street_address: "Tenniskatu 1",
    postal_code: "53100",
    phone_number: "040 100 0000",
    lts_member: true,
    level: "admin",
    password: ADMIN_HASH,
    created_at: dateAt(-90, 9, 0),
    disabled: false,
    custom: [
      { name: "Jäsenyystyyppi", value: "Aikuisjäsen" },
      { name: "Jäsennumero", value: "LTS-001" },
      { name: "Avainkortin numero", value: "KEY-001" },
    ],
  },
  {
    username: "matti",
    name: "Matti Meikäläinen",
    email: "matti@example.fi",
    street_address: "Kauppakatu 12 A 4",
    postal_code: "53100",
    phone_number: "040 123 4567",
    lts_member: true,
    level: "user",
    password: USER_HASH,
    created_at: dateAt(-45, 14, 30),
    disabled: false,
    custom: [
      { name: "Jäsenyystyyppi", value: "Aikuisjäsen" },
      { name: "Jäsennumero", value: "LTS-101" },
      { name: "Avainkortin numero", value: "KEY-101" },
    ],
  },
  {
    username: "liisa",
    name: "Liisa Virtanen",
    email: "liisa@example.fi",
    street_address: "Valtakatu 28",
    postal_code: "53100",
    phone_number: "050 987 6543",
    lts_member: true,
    level: "user",
    password: USER_HASH,
    created_at: dateAt(-30, 11, 15),
    disabled: false,
    custom: [
      { name: "Jäsenyystyyppi", value: "Juniorijäsen" },
      { name: "Avainkortin numero", value: "KEY-102" },
    ],
  },
  {
    username: "pekka",
    name: "Pekka Pelaaja",
    email: "pekka@example.fi",
    street_address: "",
    postal_code: "",
    phone_number: "",
    lts_member: false,
    level: "user",
    password: USER_HASH,
    created_at: dateAt(-10, 16, 0),
    disabled: false,
    custom: [],
  },
  {
    username: "vanha",
    name: "Vanha Käyttäjä",
    email: "vanha@example.fi",
    street_address: "Koulukatu 5",
    postal_code: "53100",
    phone_number: "044 555 1234",
    lts_member: false,
    level: "user",
    password: USER_HASH,
    created_at: dateAt(-120, 10, 0),
    disabled: true,
    custom: [{ name: "Jäsenyystyyppi", value: "Ei jäsen" }],
  },
]);

// Additional mock users so the Users DataGrid spans multiple pages (30 total -> 2 pages at 25/page)
// while keeping admin, liisa, matti, owner, and pekka on page 1 under the default username-ascending sort.
const extraUsers = [];
for (let i = 1; i <= 24; i += 1) {
  const num = String(i).padStart(2, "0");
  extraUsers.push({
    username: `pelaaja${num}`,
    name: `Pelaaja ${num}`,
    email: `pelaaja${num}@example.fi`,
    street_address: `Harjoituskatu ${i}`,
    postal_code: "53100",
    phone_number: `040 500 00${num}`,
    lts_member: i % 3 !== 0,
    level: "user",
    password: USER_HASH,
    created_at: dateAt(-5 - (i % 20), 10 + (i % 8), 0),
    disabled: i % 10 === 0,
    custom: [{ name: "Jäsenyystyyppi", value: i % 3 === 0 ? "Ei jäsen" : "Aikuisjäsen" }],
  });
}
db.users.insertMany(extraUsers);

// 3. Courts
const court1Id = ObjectId();
const court2Id = ObjectId();
const hallId = ObjectId();
const clay1Id = ObjectId();
const clay2Id = ObjectId();
const padel1Id = ObjectId();

db.courts.insertMany([
  {
    _id: court1Id,
    name: "Kenttä 1",
    booking_text: "Sisäkenttä 1 (kovapinta). Peruutus viimeistään 12h ennen vuoron alkua.",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 420, // 07:00
    week_days_close: 1320, // 22:00
    saturday_open: 480, // 08:00
    saturday_close: 1260, // 21:00
    sunday_open: 540, // 09:00
    sunday_close: 1200, // 20:00
    created_at: dateAt(-90, 9, 0),
    group: "Sisäkentät",
    targets: [],
    hour_precision: false,
  },
  {
    _id: court2Id,
    name: "Kenttä 2",
    booking_text: "Sisäkenttä 2 (kovapinta). Varaukset vain tasatunnein.",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 420,
    week_days_close: 1320,
    saturday_open: 480,
    saturday_close: 1260,
    sunday_open: 540,
    sunday_close: 1200,
    created_at: dateAt(-90, 9, 5),
    group: "Sisäkentät",
    targets: [],
    hour_precision: true,
  },
  {
    _id: hallId,
    name: "Koko halli (1+2)",
    booking_text: "Varaa molemmat sisäkentät samanaikaisesti esim. tapahtumia varten.",
    max_booking_length: 2,
    max_bookings: 2,
    cancellation_period: 24,
    week_days_open: 420,
    week_days_close: 1320,
    saturday_open: 480,
    saturday_close: 1260,
    sunday_open: 540,
    sunday_close: 1200,
    created_at: dateAt(-90, 9, 10),
    group: "Sisäkentät",
    targets: [court1Id, court2Id],
    hour_precision: true,
  },
  {
    _id: clay1Id,
    name: "Massakenttä 1",
    booking_text: "Ulkokenttä 1 (massa). Muista harjata kenttä vuoron päätteeksi.",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 6,
    week_days_open: 420,
    week_days_close: 1260, // 21:00
    saturday_open: 480,
    saturday_close: 1200, // 20:00
    sunday_open: 480,
    sunday_close: 1200,
    created_at: dateAt(-80, 10, 0),
    group: "Ulkokentät",
    targets: [],
    hour_precision: false,
  },
  {
    _id: clay2Id,
    name: "Massakenttä 2",
    booking_text: "Ulkokenttä 2 (massa). Muista harjata kenttä vuoron päätteeksi.",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 6,
    week_days_open: 420,
    week_days_close: 1260,
    saturday_open: 480,
    saturday_close: 1200,
    sunday_open: 480,
    sunday_close: 1200,
    created_at: dateAt(-80, 10, 5),
    group: "Ulkokentät",
    targets: [],
    hour_precision: false,
  },
  {
    _id: padel1Id,
    name: "Padel 1",
    booking_text: "Padel-kenttä. Mailoja voi lainata klubitalolta.",
    max_booking_length: 2,
    max_bookings: 3,
    cancellation_period: 12,
    week_days_open: 420,
    week_days_close: 1320,
    saturday_open: 480,
    saturday_close: 1320,
    sunday_open: 540,
    sunday_close: 1260,
    created_at: dateAt(-60, 12, 0),
    group: "Padel",
    targets: [],
    hour_precision: false,
  },
]);

// 4. Bookings (relative to current date so calendar & all-bookings are immediately populated)
const todayWeekday = dateAt(0, 12, 0).getDay();
const tomorrowWeekday = dateAt(1, 12, 0).getDay();
const linkedParentId = ObjectId();

db.bookings.insertMany([
  // Today's one-off bookings
  {
    _id: ObjectId(),
    username: "matti",
    title: "Matti Meikäläinen",
    custom_title: false,
    court_id: court1Id,
    begin: dateAt(0, 10, 0),
    end: dateAt(0, 11, 0),
    created_at: dateAt(-2, 12, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: -1,
    extra_info: "Kaksinpeli",
  },
  {
    _id: ObjectId(),
    username: "liisa",
    title: "Liisa Virtanen",
    custom_title: false,
    court_id: court1Id,
    begin: dateAt(0, 14, 0),
    end: dateAt(0, 15, 30),
    created_at: dateAt(-1, 18, 0),
    paid_at: dateAt(-1, 18, 5),
    expires_at: null,
    payment_type: "mobilepay",
    weekday: -1,
    extra_info: "",
  },
  {
    _id: ObjectId(),
    username: "matti",
    title: "Matti Meikäläinen",
    custom_title: false,
    court_id: court2Id,
    begin: dateAt(0, 17, 0),
    end: dateAt(0, 18, 0),
    created_at: dateAt(-3, 9, 30),
    paid_at: dateAt(-2, 10, 0),
    expires_at: null,
    payment_type: "game_pass",
    weekday: -1,
    extra_info: "Harjoitusvuoro",
  },
  {
    _id: ObjectId(),
    username: "liisa",
    title: "Liisa Virtanen",
    custom_title: false,
    court_id: padel1Id,
    begin: dateAt(0, 18, 0),
    end: dateAt(0, 19, 0),
    created_at: dateAt(-1, 15, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: -1,
    extra_info: "Nelinpeli",
  },

  // Tomorrow's one-off bookings
  {
    _id: ObjectId(),
    username: "matti",
    title: "Matti Meikäläinen",
    custom_title: false,
    court_id: court1Id,
    begin: dateAt(1, 9, 0),
    end: dateAt(1, 10, 0),
    created_at: dateAt(-1, 20, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: -1,
    extra_info: "",
  },
  {
    _id: ObjectId(),
    username: "liisa",
    title: "Liisa Virtanen",
    custom_title: false,
    court_id: clay1Id,
    begin: dateAt(1, 16, 0),
    end: dateAt(1, 17, 30),
    created_at: dateAt(-2, 11, 0),
    paid_at: dateAt(-1, 9, 0),
    expires_at: null,
    payment_type: "bank_transfer",
    weekday: -1,
    extra_info: "Harjoitusottelu",
  },

  // Linked court booking (+2 days, 12:00-13:00 on Koko halli + child records on Kenttä 1 & Kenttä 2)
  {
    _id: linkedParentId,
    username: "admin",
    title: "Seuran turnaus",
    custom_title: true,
    court_id: hallId,
    begin: dateAt(2, 12, 0),
    end: dateAt(2, 13, 0),
    created_at: dateAt(-4, 10, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: -1,
    extra_info: "Sisäinen harjoitusturnaus",
  },
  {
    _id: ObjectId(),
    username: "admin",
    title: "Seuran turnaus",
    custom_title: true,
    court_id: court1Id,
    begin: dateAt(2, 12, 0),
    end: dateAt(2, 13, 0),
    created_at: dateAt(-4, 10, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: -1,
    parent: linkedParentId,
    extra_info: "Sisäinen harjoitusturnaus",
  },
  {
    _id: ObjectId(),
    username: "admin",
    title: "Seuran turnaus",
    custom_title: true,
    court_id: court2Id,
    begin: dateAt(2, 12, 0),
    end: dateAt(2, 13, 0),
    created_at: dateAt(-4, 10, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: -1,
    parent: linkedParentId,
    extra_info: "Sisäinen harjoitusturnaus",
  },

  // Upcoming booking (+3 days)
  {
    _id: ObjectId(),
    username: "matti",
    title: "Matti Meikäläinen",
    custom_title: false,
    court_id: padel1Id,
    begin: dateAt(3, 17, 30),
    end: dateAt(3, 19, 0),
    created_at: dateAt(0, 8, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: -1,
    extra_info: "",
  },

  // Recent past bookings (for All Bookings report)
  {
    _id: ObjectId(),
    username: "matti",
    title: "Matti Meikäläinen",
    custom_title: false,
    court_id: court1Id,
    begin: dateAt(-1, 16, 0),
    end: dateAt(-1, 17, 0),
    created_at: dateAt(-5, 13, 0),
    paid_at: dateAt(-1, 15, 45),
    expires_at: null,
    payment_type: "cash",
    weekday: -1,
    extra_info: "",
  },
  {
    _id: ObjectId(),
    username: "liisa",
    title: "Liisa Virtanen",
    custom_title: false,
    court_id: court2Id,
    begin: dateAt(-3, 18, 0),
    end: dateAt(-3, 19, 0),
    created_at: dateAt(-7, 10, 0),
    paid_at: dateAt(-3, 17, 50),
    expires_at: null,
    payment_type: "mobilepay",
    weekday: -1,
    extra_info: "",
  },
  {
    _id: ObjectId(),
    username: "matti",
    title: "Matti Meikäläinen",
    custom_title: false,
    court_id: clay1Id,
    begin: dateAt(-6, 11, 0),
    end: dateAt(-6, 12, 30),
    created_at: dateAt(-9, 14, 0),
    paid_at: dateAt(-6, 10, 30),
    expires_at: null,
    payment_type: "bank_transfer",
    weekday: -1,
    extra_info: "Valmennus",
  },
  {
    _id: ObjectId(),
    username: "liisa",
    title: "Liisa Virtanen",
    custom_title: false,
    court_id: padel1Id,
    begin: dateAt(-10, 15, 0),
    end: dateAt(-10, 16, 0),
    created_at: dateAt(-14, 19, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: -1,
    extra_info: "",
  },

  // Weekly recurring bookings (started 7/6 days ago so they match today/tomorrow & future weeks)
  {
    _id: ObjectId(),
    username: "admin",
    title: "Juniorivalmennus",
    custom_title: true,
    court_id: court1Id,
    begin: dateAt(-7, 19, 0),
    end: dateAt(-7, 20, 0),
    created_at: dateAt(-14, 9, 0),
    paid_at: null,
    expires_at: null,
    payment_type: "",
    weekday: todayWeekday,
    extra_info: "Viikoittainen junioriryhmä",
  },
  {
    _id: ObjectId(),
    username: "admin",
    title: "Naisten iltavuoro",
    custom_title: true,
    court_id: clay2Id,
    begin: dateAt(-6, 18, 0),
    end: dateAt(-6, 19, 0),
    created_at: dateAt(-14, 9, 15),
    paid_at: dateAt(-10, 12, 0),
    expires_at: dateAt(60, 23, 59),
    payment_type: "bank_transfer",
    weekday: tomorrowWeekday,
    extra_info: "Kausivuoro",
  },
]);

// Additional historical one-off bookings across the past 27 days (81 rows -> 89 total in the
// default 1-month All Bookings window, giving 4 pages at 25 rows/page and exercising equal-begin
// cursor tie-breaking across courts).
const historicalCourts = [
  { id: court1Id, allowHalfHour: true },
  { id: court2Id, allowHalfHour: false },
  { id: clay1Id, allowHalfHour: true },
  { id: clay2Id, allowHalfHour: true },
  { id: padel1Id, allowHalfHour: true },
];
const historicalBookers = [
  { username: "matti", title: "Matti Meikäläinen", custom_title: false },
  { username: "liisa", title: "Liisa Virtanen", custom_title: false },
  { username: "matti", title: "Matti Meikäläinen", custom_title: false },
  { username: "liisa", title: "Liisa Virtanen", custom_title: false },
  { username: "admin", title: "Seuran harjoitus", custom_title: true },
];
const historicalPayments = ["mobilepay", "cash", "bank_transfer", "game_pass", ""];
const historicalNotes = ["Kaksinpeli", "Nelinpeli", "Harjoitusvuoro", "Valmennus", ""];
const historicalBookings = [];

for (let daysAgo = 1; daysAgo <= 27; daysAgo += 1) {
  // Three non-overlapping slots per day within 09:00-20:00 (safe for all weekdays/courts
  // and distinct from the hand-crafted past bookings at 11:00, 15:00, 16:00, 18:00).
  // Every 3rd day shares 13:00 on two different courts to exercise (begin, _id) tie-breaking.
  const slots = [
    { hour: 9, courtIdx: daysAgo % historicalCourts.length },
    { hour: 13, courtIdx: (daysAgo + 1) % historicalCourts.length },
    {
      hour: daysAgo % 3 === 0 ? 13 : 17,
      courtIdx: (daysAgo + 2) % historicalCourts.length,
    },
  ];

  slots.forEach((slot, slotIdx) => {
    const idx = (daysAgo - 1) * 3 + slotIdx;
    const court = historicalCourts[slot.courtIdx];
    const booker = historicalBookers[idx % historicalBookers.length];
    const paymentType = historicalPayments[idx % historicalPayments.length];
    const durationMinutes = court.allowHalfHour && idx % 4 === 0 ? 90 : 60;
    const endHour = slot.hour + Math.floor(durationMinutes / 60);
    const endMinute = durationMinutes % 60;

    historicalBookings.push({
      _id: ObjectId(),
      username: booker.username,
      title: booker.title,
      custom_title: booker.custom_title,
      court_id: court.id,
      begin: dateAt(-daysAgo, slot.hour, 0),
      end: dateAt(-daysAgo, endHour, endMinute),
      created_at: dateAt(-daysAgo - 3, 10 + (idx % 8), 0),
      paid_at: paymentType ? dateAt(-daysAgo, slot.hour - 1, 30) : null,
      expires_at: null,
      payment_type: paymentType,
      weekday: -1,
      extra_info: historicalNotes[idx % historicalNotes.length],
    });
  });
}

db.bookings.insertMany(historicalBookings);

// 5. Audit log entries (30 entries over the past 20 days for pagination testing)
const sampleAuditLogs = [];
const auditTemplates = [
  {
    user_id: "matti",
    category: "user",
    action: "login",
    asset_id: "matti",
    status: "allowed",
    message: 'User "matti" logged in',
  },
  {
    user_id: "matti",
    category: "booking",
    action: "create",
    asset_id: "seed-booking",
    status: "allowed",
    message: 'Booked court "Kenttä 1" for 16:00-17:00',
  },
  {
    user_id: "liisa",
    category: "user",
    action: "login",
    asset_id: "liisa",
    status: "allowed",
    message: 'User "liisa" logged in',
  },
  {
    user_id: "admin",
    category: "org",
    action: "update",
    asset_id: "help_text",
    status: "allowed",
    message: "Updated help text",
  },
  {
    user_id: "vanha",
    category: "user",
    action: "login",
    asset_id: "vanha",
    status: "denied",
    message: 'Login denied for "vanha": account disabled',
  },
];

for (let i = 0; i < 30; i += 1) {
  const tpl = auditTemplates[i % auditTemplates.length];
  sampleAuditLogs.push({
    _id: ObjectId(),
    timestamp: dateAt(-Math.floor(i / 2) - 1, 9 + (i % 10), (i * 7) % 60),
    user_agent: "Mozilla/5.0 (LTS Booking Seed)",
    ip_address: `192.0.2.${10 + (i % 20)}`,
    user_id: tpl.user_id,
    category: tpl.category,
    action: tpl.action,
    asset_id: tpl.asset_id,
    status: tpl.status,
    message: tpl.message,
  });
}

db.audit_log.insertMany(sampleAuditLogs);

print("Mock data seeded successfully!");
