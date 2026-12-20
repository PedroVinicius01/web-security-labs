# Blind SQL injection with conditional responses

- **Categoria:** SQL Injection (Blind)
- **Dificuldade:** Practitioner
- **Link do lab:** https://portswigger.net/web-security/sql-injection/blind/lab-conditional-responses
- **Ferramentas:** Burp Suite Community (Repeater + Intruder)

---

## 🎯 Objetivo

A aplicação usa um **cookie de tracking** para fazer uma consulta SQL no banco. A consulta é vulnerável a SQL injection, mas os resultados **não são exibidos na tela** — é um *blind* (cego).

O comportamento da página, porém, muda de forma sutil: quando a consulta retorna alguma linha, aparece a mensagem **"Welcome back!"**; quando não retorna nada, a mensagem **some**. Esse "aparece/some" é o único canal de informação.

Meta do lab: descobrir a senha do usuário `administrator` e fazer login com ela.

---

## 🔍 Recon / raciocínio

A primeira coisa que chama atenção: a loja **não tem campo de busca** nem parâmetro óbvio na URL para injetar. O parâmetro `?category=` existe, mas nesse lab ele é blindado.

👉 Lição que fica: **todo input controlado pelo usuário é um ponto de ataque em potencial** — e isso inclui **cookies**, não só formulários e URLs. O ponto vulnerável aqui é o cookie `TrackingId`, que o servidor joga numa query mais ou menos assim:

```sql
SELECT ... FROM tracking WHERE id = 'VALOR_DO_TrackingId'
```

Como o valor do cookie entra direto na string da query, dá pra "escapar" dela com uma aspa simples e injetar lógica SQL.

---

## 🧪 Passo a passo

### 1. Interceptar a requisição no Burp
Naveguei pela loja com o **navegador embutido do Burp** (Proxy → Open browser), com o **Intercept desligado**. Peguei uma requisição que carrega o cookie em **Proxy → HTTP history** e mandei pro **Repeater** (`Ctrl+R`).

> ⚠️ Detalhe: a *primeira* requisição da sessão ainda não carrega o `TrackingId` (o servidor só o entrega na resposta). Usei uma requisição posterior, que já leva o cookie.

### 2. Construir o oráculo (o "sim/não")
Testei injetar uma condição sempre verdadeira e uma sempre falsa no valor do cookie:

**Condição verdadeira** → "Welcome back!" **permanece**:
```
TrackingId=XXXX' AND '1'='1
```

**Condição falsa** → "Welcome back!" **some**:
```
TrackingId=XXXX' AND '1'='2
```

Isso prova duas coisas: (1) o cookie é injetável (a aspa entrou na query sem quebrar) e (2) tenho um **oráculo booleano** — posso fazer qualquer pergunta de sim/não ao banco.

### 3. Confirmar o usuário `administrator`
```
TrackingId=XXXX' AND (SELECT 'x' FROM users WHERE username='administrator')='x
```
"Welcome back!" apareceu → a tabela `users`, a coluna `username` e o usuário `administrator` existem.

### 4. Descobrir o tamanho da senha (busca binária)
Usando `LENGTH()` e indo por metades em vez de testar 1, 2, 3…:
```
TrackingId=XXXX' AND (SELECT 'x' FROM users WHERE username='administrator' AND LENGTH(password)>N)='x
```
- `>19` → "Welcome back!" aparece (verdadeiro)
- `>20` → some (falso)

Logo, a senha tem **exatamente 20 caracteres**.

### 5. Extrair a senha caractere por caractere
Usando `SUBSTRING(password, posição, 1)` para comparar cada letra:
```
TrackingId=XXXX' AND (SELECT SUBSTRING(password,1,1) FROM users WHERE username='administrator')='a
```
- Se "Welcome back!" aparece → a letra da posição testada é a letra do chute.

Testar 20 posições × 36 caracteres (a–z, 0–9) na mão seria inviável (~720 testes). Por isso automatizei com o **Burp Intruder**:

- **Attack type:** Cluster bomb (combina duas listas)
- **Posição 1** (índice da letra): payload tipo *Numbers*, de 1 a 20
- **Posição 2** (letra do chute): payload tipo *Brute forcer*, charset `abcdefghijklmnopqrstuvwxyz0123456789`, tamanho 1
- **Grep – Match:** `Welcome back` (marca automaticamente as respostas verdadeiras)

As linhas marcadas com ✓ na coluna "Welcome back" são os acertos: cada uma dá uma posição (Payload 1) e a letra correta (Payload 2). Ordenando por posição, monta-se a senha.

### 6. Login
Com a senha montada, fiz login como `administrator` → **Solved** ✅.

**Senha do administrator:** `________________` _(preencher com o resultado do Intruder)_

---

## 💥 A vulnerabilidade explicada

O servidor **confiou num dado controlado pelo usuário** (o cookie `TrackingId`) e o concatenou diretamente numa query SQL. Como o atacante controla o valor do cookie, ele controla parte da query.

Mesmo sem ver os dados na tela (*blind*), qualquer diferença observável no comportamento da aplicação — aqui, a mensagem "Welcome back!" — vira um canal para extrair informação bit a bit, transformando o banco inteiro num jogo de "sim/não".

## 🛡️ A correção

A causa raiz é a **concatenação de input em SQL**. A correção é usar **prepared statements (queries parametrizadas)**, que tratam o valor do cookie como *dado*, nunca como *comando*:

```java
// Exemplo (Java/JDBC) — parametrizado
PreparedStatement ps = conn.prepareStatement(
    "SELECT ... FROM tracking WHERE id = ?");
ps.setString(1, trackingId);
```

Assim, uma aspa dentro do `trackingId` é só uma aspa — não encerra a string nem injeta lógica. Boas práticas de reforço: validação/allowlist do formato do cookie e menor privilégio no usuário do banco.

## 🧠 Lição aprendida

> **Nunca confie no input do usuário — nenhum.** URL, formulário, cookie, cabeçalho: tudo que sai do navegador é controlado por quem está do outro lado. O dev vê um cookie e pensa "detalhe interno"; o atacante vê um campo de texto que ele mesmo preenche. Mesma coisa, dois olhares opostos.

E mesmo num cenário *blind*, onde "não dá pra ver nada", uma diferença mínima de comportamento é suficiente para vazar o banco inteiro. A correção, no fim, é a mesma de quase toda SQL injection: **prepared statements**.
