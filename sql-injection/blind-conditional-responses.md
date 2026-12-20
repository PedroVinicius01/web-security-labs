# Blind SQL injection with conditional responses

! [Blind SQL injection] (Blind-SQL-injection.png)

- Categoria: SQL Injection (Blind)
- Dificuldade: Practitioner
- Lab: https://portswigger.net/web-security/sql-injection/blind/lab-conditional-responses
- Ferramentas: Burp Suite Community (Repeater e Intruder)

## Objetivo

A aplicação usa um cookie de tracking em uma consulta SQL. A consulta é vulnerável a SQL injection, mas o resultado não aparece na tela (blind).

O comportamento da página muda de forma indireta: quando a consulta retorna alguma linha, a página exibe "Welcome back!"; quando não retorna nada, a mensagem some. Essa diferença é o único canal de informação.

Meta: recuperar a senha do usuário `administrator` e fazer login.

## Recon

A loja não tem campo de busca nem um parâmetro óbvio para injeção. O parâmetro `?category=` existe, mas nesse lab não é injetável.

O ponto vulnerável é o cookie `TrackingId`, usado pelo servidor em uma query no formato:

```sql
SELECT ... FROM tracking WHERE id = 'VALOR_DO_TrackingId'
```

Como o valor do cookie é concatenado direto na string, é possível fechar a string com uma aspa simples e injetar lógica SQL.

## Exploração

### 1. Interceptar a requisição

Naveguei pela loja usando o navegador embutido do Burp, com o Intercept desligado. Em Proxy > HTTP history peguei uma requisição que carrega o cookie e mandei para o Repeater (Ctrl+R).

Observação: a primeira requisição da sessão ainda não traz o `TrackingId` (ele só é definido na resposta). Usei uma requisição posterior.

### 2. Construir o oráculo booleano

Injetei uma condição sempre verdadeira e uma sempre falsa no valor do cookie.

Verdadeira — "Welcome back!" permanece:

```
TrackingId=XXXX' AND '1'='1
```

Falsa — "Welcome back!" some:

```
TrackingId=XXXX' AND '1'='2
```

Isso confirma que o cookie é injetável e que a presença da mensagem funciona como um oráculo de sim/não.

! [Oraculo: Welcome back aparece (AND 1=1)] (AND1=1.png)

! [Oraculo: Welcome back some (AND 1=2)] (AND1=2.png)

### 3. Confirmar o usuário administrator

```
TrackingId=XXXX' AND (SELECT 'x' FROM users WHERE username='administrator')='x
```

A mensagem apareceu, confirmando a tabela `users`, a coluna `username` e a existência do usuário `administrator`.

### 4. Descobrir o tamanho da senha

Com `LENGTH()` e busca binária, para evitar testar 1, 2, 3... em sequência:

```
TrackingId=XXXX' AND (SELECT 'x' FROM users WHERE username='administrator' AND LENGTH(password)>N)='x
```

- `>19` retorna verdadeiro
- `>20` retorna falso

A senha tem 20 caracteres.

### 5. Extrair a senha caractere por caractere

Usando `SUBSTRING(password, posicao, 1)` para comparar cada letra:

```
TrackingId=XXXX' AND (SELECT SUBSTRING(password,1,1) FROM users WHERE username='administrator')='a
```

Se a mensagem aparece, a letra daquela posição é a letra testada.

Testar 20 posições por 36 caracteres (a-z, 0-9) manualmente daria cerca de 720 requisições. Automatizei com o Burp Intruder:

- Attack type: Cluster bomb
- Posição 1 (índice da letra): payload Numbers, de 1 a 20
- Posição 2 (letra testada): payload Brute forcer, charset `abcdefghijklmnopqrstuvwxyz0123456789`, tamanho 1
- Grep - Match: `Welcome back`, para sinalizar as respostas verdadeiras

! [Extracao da senha com o Intruder] (Intruder.png)

As linhas marcadas em "Welcome back" são os acertos. Cada uma relaciona uma posição (Payload 1) a uma letra (Payload 2). Ordenando por posição, obtém-se a senha.

Observação: na versão Community o Intruder é limitado em velocidade, o que torna esse ataque lento. ZAP (fuzzer) ou sqlmap resolvem o mesmo sem essa limitação.

### 6. Login

Montada a senha, fiz login como `administrator`.

Senha do administrator: `mg47yldtmml22fgd8bc4`

## A vulnerabilidade

O servidor confiou em um dado controlado pelo cliente (o cookie `TrackingId`) e o concatenou diretamente em uma query SQL. Como o atacante controla o cookie, ele controla parte da query.

Mesmo sem exibir os dados (blind), qualquer diferença observável no comportamento — aqui, a mensagem "Welcome back!" — serve como canal para extrair informação bit a bit.

## Correção

A causa raiz é a concatenação de input em SQL. A correção é usar prepared statements (queries parametrizadas), que tratam o valor como dado, nunca como comando:

```java
PreparedStatement ps = conn.prepareStatement(
    "SELECT ... FROM tracking WHERE id = ?");
ps.setString(1, trackingId);
```

Com isso, uma aspa dentro do `trackingId` é apenas uma aspa, não encerra a string nem injeta lógica. Reforços adicionais: validação do formato do cookie e usuário de banco com menor privilégio.

## Conclusão

Qualquer input vindo do cliente pode ser um ponto de injeção, incluindo cookies e cabeçalhos, não só formulários e parâmetros de URL. Em cenários blind, uma diferença mínima de comportamento é suficiente para extrair dados sensíveis. A mitigação, como na maioria dos casos de SQL injection, é o uso de prepared statements.
