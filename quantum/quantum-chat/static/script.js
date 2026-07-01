let username = document.body.dataset.user;
let secretKey;

// 🔐 Load AES Key
async function loadKey(){

let raw = new TextEncoder().encode("1234567890123456"); // ✅ FIXED

secretKey = await crypto.subtle.importKey(
    "raw",
    raw,
    {name:"AES-GCM"},
    false,
    ["encrypt","decrypt"]
)

}

// 🔐 Encrypt
async function encryptMessage(msg) {
    let enc = new TextEncoder();
    let iv = crypto.getRandomValues(new Uint8Array(12));

    let cipher = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv },
        secretKey,
        enc.encode(msg)
    );

    return {
        cipher: Array.from(new Uint8Array(cipher)),
        iv: Array.from(iv)
    };
}

// 🔓 Decrypt
async function decryptMessage(data) {
    let dec = new TextDecoder();

    let cipher = new Uint8Array(data.cipher);
    let iv = new Uint8Array(data.iv);

    let text = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: iv },
        secretKey,
        cipher
    );

    return dec.decode(text);
}

// ✅ SINGLE sendMessage FUNCTION
async function sendMessage() {
    let input = document.getElementById("messageInput");
    let text = input.value;

    if (text.trim() === "") return;

    let receiver = username === "alice" ? "bob" : "alice";

    let encrypted = await encryptMessage(text);

    await fetch("/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            to: receiver,
            message: text,      // optional (for debug)
            data: encrypted
        })
    });

    input.value = "";
    loadMessages(); // refresh instantly
}

// 📩 Load Messages
async function loadMessages(){

let res = await fetch("/messages")
let data = await res.json()

console.log("MESSAGES:", data); // 🔥 ADD THIS

let chat = document.getElementById("chatBox")
chat.innerHTML=""

for(let m of data){

    if(!m.data){
        console.log("Invalid message format:", m)
        continue;
    }

    try{
        let text = await decryptMessage(m.data)

        let div = document.createElement("div")
        div.className = m.from===username ? "bubble sent":"bubble received"
        div.innerText = text

        chat.appendChild(div)

    }catch(e){
        console.log("decrypt error:", e, m)
    }
}
}

// 🚀 Start App
async function start(){
    try {
        await loadKey();   // MUST succeed
        loadMessages();
        setInterval(loadMessages, 1000);
    } catch (e) {
        console.error("Key loading failed:", e);
    }
}

start();