document.querySelectorAll('.hover-link').forEach(link => {
    link.addEventListener('mouseover', () => handleHover(link.href));
    link.addEventListener('touchstart', () => handleHover(link.href));
});

window.onload = () => {
    document.getElementById("resultBox").innerHTML = "";
  };
  
async function handleHover(url) {
    const res = await fetch('/api/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url })
    });
    const data = await res.json();
    const box = document.getElementById('warningBox');
    box.classList.remove('hidden');
    if (data.result === 'phishing') {
        box.textContent = `⚠️ Warning: This URL may be a phishing site!`;
        box.classList.add('danger');
        box.classList.remove('safe');
    } else {
        box.textContent = `✅ This URL appears safe.`;
        box.classList.add('safe');
        box.classList.remove('danger');
    }
}
