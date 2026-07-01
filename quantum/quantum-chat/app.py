from flask import Flask, render_template, request, jsonify, session

app = Flask(__name__)
app.secret_key = "secret"

messages = []

@app.route("/")
def home():
    return render_template("login.html")

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")

    if not username:
        return "Username required", 400

    session["user"] = username
    return render_template("chat.html", user=username)

# ✅ SEND MESSAGE
@app.route("/send", methods=["POST"])
def send():
    if "user" not in session:
        return jsonify({"error": "Not logged in"}), 403

    data = request.get_json()

    # 🔥 VALIDATION
    if not data or "data" not in data or "to" not in data:
        return jsonify({"error": "Invalid message format"}), 400

    message = {
        "from": session["user"],
        "to": data["to"],
        "data": data["data"]
    }

    messages.append(message)

    print("Stored:", message)  # debug

    return jsonify({"status": "success"})

# ✅ CLEAR OLD MESSAGES (DEBUG)
@app.route("/clear")
def clear():
    global messages
    messages = []
    return "All messages cleared!"

# ✅ GET MESSAGES
@app.route("/messages")
def get_messages():
    if "user" not in session:
        return jsonify([])

    user = session["user"]

    user_msgs = [
        m for m in messages
        if m.get("to") == user or m.get("from") == user
    ]

    print("Sending messages:", user_msgs)  # debug

    return jsonify(user_msgs)

if __name__ == "__main__":
    app.run(debug=True)