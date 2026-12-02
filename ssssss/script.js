const DATABASE_KEY = "hisob-database-v1";
const SESSION_KEY = "hisob-session-v1";
const PBKDF2_ITERATIONS = 120000;

const authCard = document.getElementById("auth-card");
const profileCard = document.getElementById("profile-card");
const loginForm = document.getElementById("login-form");
const registerForm = document.getElementById("register-form");
const loginTab = document.getElementById("login-tab");
const registerTab = document.getElementById("register-tab");
const formTitle = document.getElementById("form-title");
const formKicker = document.getElementById("form-kicker");
const formMessage = document.getElementById("form-message");

function readDatabase() {
  const saved = localStorage.getItem(DATABASE_KEY);
  if (!saved) return { users: [] };

  const database = JSON.parse(saved);
  if (!database || !Array.isArray(database.users)) {
    throw new Error("Saqlangan ma’lumotlar formati noto‘g‘ri.");
  }
  return database;
}

function saveDatabase(database) {
  localStorage.setItem(DATABASE_KEY, JSON.stringify(database));
}

function normalizePhone(phone) {
  return phone.replace(/\D/g, "");
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function hashPassword(password, salt) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    key,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

function setMessage(message, isError) {
  formMessage.textContent = message;
  formMessage.style.color = isError ? "var(--danger)" : "var(--green)";
}

function showAuth(mode) {
  authCard.classList.remove("is-hidden");
  profileCard.classList.add("is-hidden");
  formMessage.textContent = "";
  const isRegister = mode === "register";
  loginForm.classList.toggle("is-hidden", isRegister);
  registerForm.classList.toggle("is-hidden", !isRegister);
  loginTab.classList.toggle("is-active", !isRegister);
  registerTab.classList.toggle("is-active", isRegister);
  loginTab.setAttribute("aria-selected", String(!isRegister));
  registerTab.setAttribute("aria-selected", String(isRegister));
  formTitle.textContent = isRegister ? "Yangi hisob yarating" : "Hisobga kirish";
  formKicker.textContent = isRegister ? "BIR QADAMDA" : "XUSH KELIBSIZ";
}

function showProfile(user) {
  authCard.classList.add("is-hidden");
  profileCard.classList.remove("is-hidden");
  document.getElementById("profile-name").textContent = `${user.firstName} ${user.lastName}`;
  document.getElementById("profile-phone").textContent = user.phone;
  document.getElementById("profile-email").textContent = user.email;
  document.getElementById("profile-avatar").textContent = user.firstName.charAt(0).toUpperCase();
}

function findSignedInUser() {
  const userId = sessionStorage.getItem(SESSION_KEY);
  if (!userId) return null;
  const user = readDatabase().users.find((item) => item.id === userId);
  if (!user) sessionStorage.removeItem(SESSION_KEY);
  return user || null;
}

loginTab.addEventListener("click", () => showAuth("login"));
registerTab.addEventListener("click", () => showAuth("register"));

registerForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setMessage("", false);
  if (!registerForm.reportValidity()) return;

  const values = new FormData(registerForm);
  const firstName = String(values.get("firstName")).trim();
  const lastName = String(values.get("lastName")).trim();
  const phone = String(values.get("phone")).trim();
  const normalizedPhone = normalizePhone(phone);
  const email = String(values.get("email")).trim().toLowerCase();
  const password = String(values.get("password"));

  if (normalizedPhone.length < 9 || normalizedPhone.length > 15) {
    setMessage("Telefon raqamni to‘g‘ri kiriting.", true);
    return;
  }
  if (!firstName || !lastName) {
    setMessage("Ism va familiyani kiriting.", true);
    return;
  }
  if (password.length < 8) {
    setMessage("Parol kamida 8 ta belgidan iborat bo‘lishi kerak.", true);
    return;
  }

  try {
    const database = readDatabase();
    const duplicate = database.users.some(
      (user) => normalizePhone(user.phone) === normalizedPhone || user.email.toLowerCase() === email
    );
    if (duplicate) {
      setMessage("Bu telefon raqam yoki elektron pochta bilan hisob mavjud.", true);
      return;
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const user = {
      id: crypto.randomUUID(),
      firstName,
      lastName,
      phone,
      email,
      passwordSalt: bytesToHex(salt),
      passwordHash: await hashPassword(password, salt),
      createdAt: new Date().toISOString()
    };

    database.users.push(user);
    saveDatabase(database);
    sessionStorage.setItem(SESSION_KEY, user.id);
    registerForm.reset();
    showProfile(user);
  } catch (error) {
    console.error("Hisobni saqlashda xatolik:", error);
    setMessage("Hisobni saqlab bo‘lmadi. Brauzer sozlamalarini tekshirib qayta urinib ko‘ring.", true);
  }
});

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setMessage("", false);
  if (!loginForm.reportValidity()) return;

  const values = new FormData(loginForm);
  const phone = normalizePhone(String(values.get("phone")));
  const password = String(values.get("password"));

  if (phone.length < 9 || phone.length > 15) {
    setMessage("Telefon raqamni to‘g‘ri kiriting.", true);
    return;
  }

  try {
    const user = readDatabase().users.find((item) => normalizePhone(item.phone) === phone);
    if (!user) {
      setMessage("Telefon raqam yoki parol noto‘g‘ri.", true);
      return;
    }

    const salt = Uint8Array.from(
      user.passwordSalt.match(/.{2}/g) || [],
      (byte) => parseInt(byte, 16)
    );
    const candidateHash = await hashPassword(password, salt);
    if (candidateHash !== user.passwordHash) {
      setMessage("Telefon raqam yoki parol noto‘g‘ri.", true);
      return;
    }

    sessionStorage.setItem(SESSION_KEY, user.id);
    loginForm.reset();
    showProfile(user);
  } catch (error) {
    console.error("Hisobga kirishda xatolik:", error);
    setMessage("Ma’lumotlarni o‘qib bo‘lmadi. Qayta urinib ko‘ring.", true);
  }
});

document.getElementById("logout-button").addEventListener("click", () => {
  sessionStorage.removeItem(SESSION_KEY);
  showAuth("login");
});

try {
  const signedInUser = findSignedInUser();
  if (signedInUser) showProfile(signedInUser);
} catch (error) {
  console.error("Saqlangan hisoblarni o‘qishda xatolik:", error);
  setMessage("Saqlangan ma’lumotlarni o‘qib bo‘lmadi. Brauzer xotirasini tekshiring.", true);
}