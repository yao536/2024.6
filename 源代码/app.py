"""
Flask Web应用 - 钓鱼网站检测系统
提供Web界面用于检测钓鱼网站
"""
from flask import Flask, render_template, request, jsonify
import pandas as pd
import numpy as np
from feature_extractor import CombinedFeatureExtractor, calculate_phishing_score
from model_trainer import PhishingModelTrainer
import joblib
from pathlib import Path
import os
from urllib.parse import urlparse
import ipaddress
import socket

app = Flask(__name__)
app.config['JSON_AS_ASCII'] = False
ALLOW_LOCAL_TESTING = os.getenv('ALLOW_LOCAL_TESTING', '1') == '1'
ALLOW_PRIVATE_NETWORK = os.getenv('ALLOW_PRIVATE_NETWORK', '1') == '1'

# 初始化组件
feature_extractor = CombinedFeatureExtractor()
model_trainer = PhishingModelTrainer()

# 自动检测并加载模型（优先顺序：ensemble > random_forest > gradient_boosting > 其他）
model_dir = Path("models")
model_priority = ["ensemble", "random_forest", "gradient_boosting", "logistic_regression", "svm", "mlp"]

model_loaded = False
for model_name in model_priority:
    model_path = model_dir / f"{model_name}.pkl"
    scaler_path = model_dir / f"{model_name}_scaler.pkl"
    
    if model_path.exists():
        try:
            model_trainer.best_model = joblib.load(model_path)
            model_trainer.best_model_name = model_name
            if scaler_path.exists():
                model_trainer.scaler = joblib.load(scaler_path)
            print(f"✓ 模型已加载: {model_name}")
            model_loaded = True
            break
        except Exception as e:
            print(f"加载模型 {model_name} 时出错: {e}")
            continue

if not model_loaded:
    # 如果按优先级都没找到，尝试加载任何可用的模型文件
    model_files = list(model_dir.glob("*.pkl"))
    model_files = [f for f in model_files if "_scaler" not in f.name]
    
    if model_files:
        try:
            model_path = model_files[0]
            model_name = model_path.stem
            model_trainer.best_model = joblib.load(model_path)
            model_trainer.best_model_name = model_name
            
            scaler_path = model_dir / f"{model_name}_scaler.pkl"
            if scaler_path.exists():
                model_trainer.scaler = joblib.load(scaler_path)
            
            print(f"✓ 模型已加载: {model_name}")
            model_loaded = True
        except Exception as e:
            print(f"加载模型时出错: {e}")
    
    if not model_loaded:
        print("⚠ 警告: 未找到可用的模型文件，请先运行 python train.py 训练模型")
        print("   将使用基于规则的检测方法")


@app.route('/')
def index():
    """主页"""
    return render_template('index.html')


@app.route('/api/detect', methods=['POST'])
def detect():
    """检测API接口"""
    try:
        data = request.get_json()
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({
                'success': False,
                'error': 'URL不能为空'
            }), 400
        
        # URL校验
        parsed_url = urlparse(url if url.startswith(('http://', 'https://')) else 'https://' + url)
        if parsed_url.scheme not in ('http', 'https'):
            return jsonify({'success': False, 'error': '仅支持http/https协议'}), 400
        host = parsed_url.netloc.split(':')[0].lower()

        # SSRF防护：拒绝内网、环回、保留地址
        try:
            ip_obj = None
            try:
                ip_obj = ipaddress.ip_address(host)
            except ValueError:
                try:
                    resolved_ip = socket.gethostbyname(host)
                    ip_obj = ipaddress.ip_address(resolved_ip)
                except Exception:
                    ip_obj = None
            if ip_obj and (
                ((ip_obj.is_private) and not ALLOW_PRIVATE_NETWORK) or ip_obj.is_reserved or ip_obj.is_link_local or
                (ip_obj.is_loopback and not ALLOW_LOCAL_TESTING)
            ):
                return jsonify({'success': False, 'error': '目标地址不允许（内网/环回）'}), 400
        except Exception:
            pass

        # 提取特征
        features = feature_extractor.extract_all_features(url)
        
        # 调试信息：打印关键特征
        print(f"\n=== 特征提取结果 ===")
        print(f"URL: {url}")
        print(f"status_code: {features.get('status_code', 0)}")
        print(f"content_length: {features.get('content_length', 0)}")
        print(f"iframe_count: {features.get('iframe_count', 0)}")
        print(f"IframeOrFrame: {features.get('IframeOrFrame', 0)}")
        print(f"form_count: {features.get('form_count', 0)}")
        print(f"suspicious_forms: {features.get('suspicious_forms', 0)}")
        print(f"popup_count: {features.get('popup_count', 0)}")
        print(f"PopUpWindow: {features.get('PopUpWindow', 0)}")
        print(f"Redirect: {features.get('Redirect', 0)}")
        print(f"===================\n")
        
        # 检查网页特征是否成功提取
        webpage_features_failed = (features.get('status_code', 0) == 0 and 
                                   features.get('content_length', 0) == 0)
        if webpage_features_failed:
            print("⚠ 警告：网页特征提取失败，仅使用URL特征进行检测")
        
        # 预测
        if model_trainer.best_model is None:
            # 如果没有模型，使用简单的规则判断
            phishing_score = calculate_phishing_score(features)
            is_phishing = phishing_score >= 0.5
            probability = phishing_score
        else:
            # 使用模型预测
            try:
                # 根据模型类型决定是否使用标准化
                # 需要标准化的模型：logistic_regression, svm, mlp
                # 不需要标准化的模型：random_forest, gradient_boosting, ensemble
                models_need_scaler = ['logistic_regression', 'svm', 'mlp']
                use_scaler = (model_trainer.best_model_name in models_need_scaler and 
                             hasattr(model_trainer.scaler, 'transform'))
                
                # 只使用数值特征
                numeric_features = {k: v for k, v in features.items() 
                                  if isinstance(v, (int, float))}
                feature_df_numeric = pd.DataFrame([numeric_features])
                
                # 尝试获取训练时的特征列顺序（如果模型有feature_names_属性）
                # 如果没有，就使用当前提取的特征顺序
                if hasattr(model_trainer.best_model, 'feature_names_in_'):
                    # 使用训练时的特征顺序
                    expected_features = list(model_trainer.best_model.feature_names_in_)
                    # 确保特征顺序一致，缺失的特征用0填充
                    feature_df_numeric = feature_df_numeric.reindex(columns=expected_features, fill_value=0)
                    print(f"使用模型特征顺序: {len(expected_features)} 个特征")
                elif hasattr(model_trainer.best_model, 'n_features_in_'):
                    # 如果特征数量不匹配，尝试对齐
                    n_features = model_trainer.best_model.n_features_in_
                    current_features = len(feature_df_numeric.columns)
                    if current_features != n_features:
                        print(f"警告: 特征数量不匹配 (提取: {current_features}, 模型期望: {n_features})")
                        # 如果特征太少，用0填充缺失的特征
                        # 注意：这种方法不理想，因为特征顺序可能不对
                        # 理想情况下应该保存训练时的特征列名
                        if current_features < n_features:
                            missing_count = n_features - current_features
                            # 使用更合理的填充方式：在末尾添加0值列
                            for i in range(missing_count):
                                feature_df_numeric[f'_missing_{i}'] = 0
                            print(f"警告: 已填充 {missing_count} 个缺失特征，可能影响预测准确性")
                        elif current_features > n_features:
                            # 如果特征太多，只取前n个
                            feature_df_numeric = feature_df_numeric.iloc[:, :n_features]
                            print(f"已截取前 {n_features} 个特征")
                
                # 确保特征数量正确
                if hasattr(model_trainer.best_model, 'n_features_in_'):
                    n_features = model_trainer.best_model.n_features_in_
                    if len(feature_df_numeric.columns) != n_features:
                        # 最后一次检查，确保数量匹配
                        if len(feature_df_numeric.columns) < n_features:
                            for i in range(len(feature_df_numeric.columns), n_features):
                                feature_df_numeric[f'pad_{i}'] = 0
                        elif len(feature_df_numeric.columns) > n_features:
                            feature_df_numeric = feature_df_numeric.iloc[:, :n_features]
                
                if use_scaler:
                    feature_array = model_trainer.scaler.transform(feature_df_numeric)
                else:
                    feature_array = feature_df_numeric.values
                
                # 确保数组形状正确
                if feature_array.shape[1] != model_trainer.best_model.n_features_in_:
                    print(f"最终特征数量: {feature_array.shape[1]}, 模型期望: {model_trainer.best_model.n_features_in_}")
                    # 如果还是不对，回退到规则判断
                    raise ValueError(f"特征数量不匹配: {feature_array.shape[1]} vs {model_trainer.best_model.n_features_in_}")
                
                prediction = model_trainer.best_model.predict(feature_array)[0]
                probability = model_trainer.best_model.predict_proba(feature_array)[0][1]
                is_phishing = prediction == 1
                print(f"模型预测成功: {'钓鱼网站' if is_phishing else '正常网站'}, 概率: {probability:.2%}")
            except Exception as e:
                print(f"模型预测出错: {e}")
                import traceback
                traceback.print_exc()
                # 回退到规则判断
                phishing_score = calculate_phishing_score(features)
                is_phishing = phishing_score >= 0.5
                probability = phishing_score
                print(f"使用规则判断，评分: {phishing_score:.2%}")
        
        # 检查是否为知名网站（白名单机制）- 需要在分析风险因素之前
        # 使用精确域名匹配，避免误匹配（如 fake-github.com）
        parsed_url = urlparse(url if url.startswith(('http://', 'https://')) else 'https://' + url)
        domain = parsed_url.netloc.lower()
        # 移除端口号
        if ':' in domain:
            domain = domain.split(':')[0]
        
        trusted_domains = ['github.com', 'google.com', 'microsoft.com', 'apple.com', 
                          'baidu.com', 'qq.com', 'taobao.com', 'alipay.com',
                          'amazon.com', 'facebook.com', 'twitter.com', 'linkedin.com',
                          'stackoverflow.com', 'wikipedia.org', 'youtube.com']
        # 精确匹配域名（完全匹配或主域名匹配）
        # 例如：github.com, www.github.com, api.github.com 都匹配
        # 但 fake-github.com 不匹配
        is_trusted = False
        for trusted_domain in trusted_domains:
            if domain == trusted_domain or domain == f'www.{trusted_domain}' or domain.endswith(f'.{trusted_domain}'):
                is_trusted = True
                break
        
        if is_trusted:
            # 如果是知名网站，降低风险评分
            probability = min(probability, 0.2)  # 最多给20%风险
            is_phishing = False
            print(f"检测到知名网站，降低风险评分")
        
        # 分析特征
        risk_factors = _analyze_risk_factors(features, webpage_features_failed)
        
        # 检查是否为本地地址（localhost, 127.0.0.1等）
        is_local_address = False
        try:
            if domain in ['localhost', '127.0.0.1', '::1']:
                is_local_address = True
            else:
                # 尝试解析IP地址
                try:
                    ip_obj = ipaddress.ip_address(domain)
                    if ip_obj.is_loopback or ip_obj.is_private:
                        is_local_address = True
                except ValueError:
                    # 不是IP地址，尝试DNS解析
                    try:
                        resolved_ip = socket.gethostbyname(domain)
                        ip_obj = ipaddress.ip_address(resolved_ip)
                        if ip_obj.is_loopback or ip_obj.is_private:
                            is_local_address = True
                    except Exception:
                        pass
        except Exception:
            pass
        
        # 如果风险因素很多但概率很低，可能是模型预测错误，使用规则评分
        # 但排除知名网站
        if not is_trusted and len(risk_factors) > 3 and probability < 0.5:
            # 使用规则评分重新计算
            rule_score = calculate_phishing_score(features)
            if rule_score > probability:
                probability = rule_score
                is_phishing = rule_score >= 0.5
                print(f"检测到风险因素较多({len(risk_factors)}个)但概率较低({probability:.2%})，使用规则评分: {rule_score:.2%}")
        
        # 根据风险因素数量和组合进一步调整概率（排除知名网站）
        if not is_trusted:
            # 检查是否有高风险特征组合
            high_risk_combinations = [
                # 未使用HTTPS + iframe + 表单（高风险组合）
                ('未使用HTTPS协议' in risk_factors and '包含iframe' in risk_factors and '表单包含敏感字段' in risk_factors),
                # 未使用HTTPS + 表单包含敏感字段 + 弹窗（高风险组合）
                ('未使用HTTPS协议' in risk_factors and '表单包含敏感字段' in risk_factors and '包含弹窗脚本' in risk_factors),
                # iframe + 表单包含敏感字段（高风险组合）
                ('包含iframe' in risk_factors and '表单包含敏感字段' in risk_factors),
            ]
            
            if any(high_risk_combinations):
                # 高风险特征组合，至少给高风险
                probability = max(probability, 0.7)
                is_phishing = True
                print(f"检测到高风险特征组合，提升为高风险")
            # 对于只有"未使用HTTPS"和"SSL证书无效"的情况，根据其他因素判断
            elif '未使用HTTPS协议' in risk_factors and 'SSL证书无效' in risk_factors:
                # 检查是否有其他可疑因素
                other_risk_factors = [f for f in risk_factors if f not in ['未使用HTTPS协议', 'SSL证书无效']]
                if len(other_risk_factors) >= 2:
                    # 有其他可疑因素，提升为高风险
                    if not is_local_address and probability < 0.7:
                        probability = max(probability, 0.7)
                        is_phishing = True
                        print(f"检测到未使用HTTPS且SSL证书无效，加上其他风险因素，提升为高风险")
                elif len(other_risk_factors) >= 1:
                    # 只有1个其他可疑因素，给中风险
                    if probability < 0.4:
                        probability = max(probability, 0.4)
                        print(f"检测到未使用HTTPS且SSL证书无效，加上其他风险因素，提升为中风险")
                else:
                    # 没有其他可疑因素，仅给低风险（可能是老旧但正常的网站）
                    if probability < 0.3 and not is_local_address:
                        probability = max(probability, 0.3)
                        print(f"仅检测到未使用HTTPS且SSL证书无效，提升为低风险")
                    elif is_local_address and probability < 0.4:
                        probability = max(probability, 0.4)
                        print(f"检测到本地地址未使用HTTPS且SSL证书无效，提升为中风险")
            # 对于本地地址，如果同时有未使用HTTPS和SSL证书无效，至少给中风险
            elif is_local_address and '未使用HTTPS协议' in risk_factors and 'SSL证书无效' in risk_factors:
                if probability < 0.4:
                    probability = max(probability, 0.4)
                    print(f"检测到本地地址存在安全风险，提升为中风险")
            elif len(risk_factors) >= 4:
                # 如果有4个或更多风险因素，至少给中风险
                if probability < 0.5:
                    probability = max(probability, 0.5)
                    is_phishing = True
                # 如果有5个或更多风险因素，至少给高风险
                if len(risk_factors) >= 5 and probability < 0.7:
                    probability = max(probability, 0.7)
                    is_phishing = True
        
        return jsonify({
            'success': True,
            'url': url,
            'is_phishing': bool(is_phishing),
            'probability': float(probability),
            'risk_level': '高风险' if probability >= 0.7 else '中风险' if probability >= 0.4 else '低风险',
            'risk_factors': risk_factors,
            'features': {k: float(v) if isinstance(v, (int, float, np.number)) else str(v) 
                        for k, v in features.items()}
        })
    
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


    


def _analyze_risk_factors(features, webpage_features_failed=False):
    """分析风险因素"""
    factors = []
    
    # 如果网页特征提取失败，添加警告信息
    if webpage_features_failed:
        factors.append('网页特征提取失败（可能网站无法访问）')
    
    if features.get('has_ip', 0) == 1:
        factors.append('URL包含IP地址')
    
    if features.get('has_at_symbol', 0) == 1:
        factors.append('URL包含@符号')
    
    if features.get('url_length', 0) > 100:
        factors.append('URL长度异常')
    
    if features.get('suspicious_keywords', 0) > 1:  # 降低阈值
        factors.append('包含可疑关键词')
    
    if features.get('https_used', 0) == 0:
        factors.append('未使用HTTPS协议')
    
    if features.get('ssl_cert_valid', 0) == 0:
        factors.append('SSL证书无效')
    
    if features.get('iframe_count', 0) > 0:  # 降低阈值
        factors.append('包含iframe')
    
    # 弹窗检测：如果有弹窗且同时存在其他可疑特征，则视为风险
    popup_count = features.get('popup_count', 0)
    if popup_count > 0:
        # 如果同时有表单或iframe，弹窗更可疑
        if features.get('suspicious_forms', 0) > 0 or features.get('iframe_count', 0) > 0:
            factors.append('包含弹窗脚本')
        elif popup_count > 2:  # 多个弹窗也视为风险
            factors.append('包含多个弹窗脚本')
    
    # 表单检测：只有包含敏感字段的表单才可疑
    if features.get('suspicious_forms', 0) > 0:
        factors.append('表单包含敏感字段')
    elif features.get('form_count', 0) > 3:  # 只有表单数量很多才可疑
        factors.append('包含多个表单')
    
    # 域名注册时间：只有非常新的域名才可疑（domain_age_days为0表示无法查询，不算风险）
    domain_age = features.get('domain_age_days', 0)
    if domain_age > 0 and domain_age < 90:  # 只有明确查询到且小于90天才可疑
        factors.append('域名注册时间很短（小于90天）')
    
    if features.get('meta_refresh', 0) == 1:
        factors.append('包含自动刷新/重定向')
    
    # 提高脚本数量阈值（现代网站通常有很多脚本）
    if features.get('script_count', 0) > 10:  # 从3改为10
        factors.append('包含大量脚本')
    
    if not factors:
        factors.append('未发现明显风险因素')
    
    return factors




if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)

