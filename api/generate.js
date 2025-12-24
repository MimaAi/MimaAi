const axios = require('axios');
const cheerio = require('cheerio');

module.exports = async (req, res) => {
  // تمكين CORS
  res.setHeader('Access-Control-Allow-Credentials', true);
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS,PATCH,DELETE,POST,PUT');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'X-CSRF-Token, X-Requested-With, Accept, Accept-Version, Content-Length, Content-MD5, Content-Type, Date, X-Api-Version'
  );

  if (req.method === 'OPTIONS') {
    res.status(200).end();
    return;
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'الطريقة غير مسموحة' });
  }

  try {
    const { username, password } = req.body;
    
    if (!username || !password) {
      return res.status(400).json({ 
        success: false, 
        message: 'اسم المستخدم وكلمة المرور مطلوبان' 
      });
    }

    const baseHeaders = {
      'User-Agent': 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
      'Accept-Language': 'ar-AE,ar;q=0.9,en-US;q=0.8,en;q=0.7',
      'Connection': 'keep-alive',
    };

    const session = axios.create({
      headers: baseHeaders,
      timeout: 30000,
      withCredentials: true,
    });

    console.log(`محاولة تسجيل الدخول بحساب: ${username}`);
    
    try {
      const homeResponse = await session.get("https://smm-center.com/account");
      const $ = cheerio.load(homeResponse.data);
      const csrfToken = $('input[name="_csrf"]').val();

      if (!csrfToken) {
        return res.status(400).json({ 
          success: false, 
          message: 'فشل في الحصول على CSRF token' 
        });
      }

      const loginData = new URLSearchParams({
        'LoginForm[username]': username,
        'LoginForm[password]': password,
        'LoginForm[remember]': '1',
        '_csrf': csrfToken
      }).toString();

      const loginHeaders = {
        ...baseHeaders,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Origin': 'https://smm-center.com',
        'Referer': 'https://smm-center.com/',
      };

      const loginResponse = await session.post(
        "https://smm-center.com/",
        loginData,
        { headers: loginHeaders }
      );

      const responseText = loginResponse.data.toLowerCase();
      if (!responseText.includes("dashboard") && !responseText.includes("account")) {
        return res.status(401).json({ 
          success: false, 
          message: 'فشل تسجيل الدخول - اسم المستخدم أو كلمة المرور غير صحيحة' 
        });
      }

      console.log(`تم تسجيل الدخول بحساب ${username} بنجاح`);

      const apiKey = await generateApiKey(session, username);
      
      if (apiKey) {
        return res.status(200).json({ 
          success: true, 
          apiKey: apiKey,
          message: 'تم إنشاء مفتاح API بنجاح'
        });
      } else {
        return res.status(400).json({ 
          success: false, 
          message: 'فشل في إنشاء مفتاح API' 
        });
      }

    } catch (error) {
      console.error(`خطأ في معالجة حساب ${username}:`, error.message);
      return res.status(500).json({ 
        success: false, 
        message: `خطأ في الخادم: ${error.message}` 
      });
    }

  } catch (error) {
    console.error('خطأ عام:', error);
    return res.status(500).json({ 
      success: false, 
      message: 'حدث خطأ غير متوقع' 
    });
  }
};

async function generateApiKey(session, username) {
  try {
    const accountUrl = "https://smm-center.com/account";
    const response = await session.get(accountUrl);
    const $ = cheerio.load(response.data);

    let apiForm = null;
    $('form').each((i, form) => {
      const formAction = $(form).attr('action') || '';
      if (formAction.includes('newkey')) {
        apiForm = form;
        return false;
      }
    });

    if (!apiForm) {
      return null;
    }

    const apiCsrfToken = $(apiForm).find('input[name="_csrf"]').val();
    if (!apiCsrfToken) {
      return null;
    }

    const newkeyUrl = "https://smm-center.com/account/newkey";
    const postData = new URLSearchParams({
      '_csrf': apiCsrfToken
    }).toString();

    const postHeaders = {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Origin': 'https://smm-center.com',
      'Referer': accountUrl,
    };

    const newkeyResponse = await session.post(
      newkeyUrl,
      postData,
      { headers: postHeaders }
    );

    if (newkeyResponse.status === 200) {
      const apiKey = extractApiKeyFromResponse(newkeyResponse.data);
      return apiKey;
    }

    return null;
  } catch (error) {
    console.error(`خطأ في إنشاء مفتاح API لـ ${username}:`, error.message);
    return null;
  }
}

function extractApiKeyFromResponse(htmlContent) {
  const $ = cheerio.load(htmlContent);
  const successAlerts = $('.alert-success');
  
  for (let i = 0; i < successAlerts.length; i++) {
    const alertText = $(successAlerts[i]).text();
    const keyMatch = alertText.match(/[a-fA-F0-9]{32}/);
    if (keyMatch) {
      return keyMatch[0];
    }
  }
  
  const allText = $('body').text();
  const keyPattern = /\b[a-fA-F0-9]{32}\b/g;
  const matches = allText.match(keyPattern) || [];
  
  for (const key of matches) {
    if (!/^[0-9]+$/.test(key)) {
      return key;
    }
  }
  
  return null;
}
